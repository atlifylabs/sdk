//! Ark (Paper) proof of concept. Local Markdown revisions form a DAG.
//! Simultaneous edits stay independently readable until an explicit merge.
use anyhow::{Context, Result, ensure};
use atlify_heim::{App, MAX_RECORD, Replica};
use clap::{Parser, Subcommand};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    path::PathBuf,
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    profile: PathBuf,
    #[command(subcommand)]
    command: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    /// Read Markdown from stdin. Repeat --parent to merge concurrent heads.
    Save {
        document: String,
        #[arg(long)]
        parent: Vec<String>,
    },
    /// List current revision IDs for one document.
    Heads { document: String },
    /// Write an exact revision of a document to stdout.
    Show { document: String, revision: String },
    /// Upload pending revisions and catch up with other devices.
    Sync,
}

#[derive(Serialize, Deserialize)]
struct Edit {
    version: u8,
    document: String,
    parents: Vec<[u8; 32]>,
    markdown: String,
}
impl Edit {
    fn key(&self) -> Result<String> {
        ensure!(
            self.version == 1
                && !self.document.trim().is_empty()
                && self.document.len() <= 128
                && !self.document.chars().any(char::is_control),
            "invalid Ark document"
        );
        ensure!(
            self.parents.len() <= 64 && self.parents.windows(2).all(|w| w[0] < w[1]),
            "invalid parent list"
        );
        let bytes = postcard::to_stdvec(self)?;
        ensure!(bytes.len() <= MAX_RECORD, "document too large");
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }
}

struct Notebook(Connection);
impl Notebook {
    fn new(db: Connection) -> Result<Self> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS edits(
            id TEXT PRIMARY KEY, doc TEXT NOT NULL, body BLOB NOT NULL, local INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS parents(
            doc TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY(doc,parent));",
        )?;
        Ok(Self(db))
    }

    fn save(&mut self, e: &Edit, local: bool) -> Result<String> {
        let key = e.key()?;
        let tx = self.0.transaction()?;
        for p in &e.parents {
            let parent = blake3::Hash::from(*p).to_hex().to_string();
            if local {
                let valid: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM edits WHERE doc=?1 AND id=?2)",
                    (&e.document, &parent),
                    |r| r.get(0),
                )?;
                ensure!(valid, "unknown parent for this document");
            }
            // A remote child can arrive first. Remember its parent reference.
            tx.execute(
                "INSERT OR IGNORE INTO parents VALUES (?1,?2)",
                (&e.document, parent),
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO edits VALUES(?1,?2,?3,?4)",
            (&key, &e.document, postcard::to_stdvec(e)?, local),
        )?;
        tx.commit()?;
        Ok(key)
    }
    fn heads(&self, document: &str) -> Result<Vec<String>> {
        Ok(self
            .0
            .prepare(
                "SELECT id FROM edits WHERE doc=?1 AND id NOT IN
            (SELECT parent FROM parents WHERE doc=?1) ORDER BY id",
            )?
            .query_map([document], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
    fn stage(&mut self, client: &mut Replica) -> Result<()> {
        loop {
            use rusqlite::OptionalExtension;
            let next = self
                .0
                .query_row(
                    "SELECT id,body FROM edits WHERE local=1 ORDER BY rowid LIMIT 1",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .optional()?;
            let Some((id, bytes)) = next else { break };
            client.queue(&bytes)?;
            self.0
                .execute("UPDATE edits SET local=0 WHERE id=?1", [id])?;
        }
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Args::parse();
    let mut client = Replica::open(&args.profile, App::Ark)?;
    let mut book = Notebook::new(Connection::open(args.profile.join("ark.sqlite"))?)?;
    match args.command {
        Cmd::Save { document, parent } => {
            let mut markdown = String::new();
            io::stdin()
                .lock()
                .take(MAX_RECORD as u64 + 1)
                .read_to_string(&mut markdown)?;
            let mut parents: Vec<_> = parent
                .iter()
                .map(|x| blake3::Hash::from_hex(x).map(|h| *h.as_bytes()))
                .collect::<Result<_, _>>()?;
            parents.sort();
            ensure!(
                !parents.is_empty() || book.heads(&document)?.is_empty(),
                "supply the revision you edited with --parent"
            );
            println!(
                "{}",
                book.save(
                    &Edit {
                        version: 1,
                        document,
                        parents,
                        markdown
                    },
                    true
                )?
            );
        }
        Cmd::Heads { document } => {
            for h in book.heads(&document)? {
                println!("{h}");
            }
        }
        Cmd::Show { document, revision } => {
            let body: Vec<u8> = book
                .0
                .query_row(
                    "SELECT body FROM edits WHERE doc=?1 AND id=?2",
                    (document, revision),
                    |row| row.get(0),
                )
                .context("revision not found")?;
            let e: Edit = postcard::from_bytes(&body)?;
            io::stdout().write_all(e.markdown.as_bytes())?;
        }
        Cmd::Sync => {
            book.stage(&mut client)?;
            let report = client
                .sync(|bytes| {
                    let (edit, tail) = postcard::take_from_bytes::<Edit>(bytes)?;
                    ensure!(tail.is_empty(), "invalid Ark event");
                    book.save(&edit, false)?;
                    Ok(())
                })
                .await?;
            println!("{}", serde_json::to_string(&report)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_changes_survive_until_a_manual_merge() -> Result<()> {
        let mut book = Notebook::new(Connection::open_in_memory()?)?;
        let edit = |text: &str, ids: &[&str]| {
            let mut parents: Vec<_> = ids
                .iter()
                .map(|x| *blake3::Hash::from_hex(x).unwrap().as_bytes())
                .collect();
            parents.sort();
            Edit {
                version: 1,
                document: "field".to_owned(),
                parents,
                markdown: text.into(),
            }
        };
        let start = book.save(&edit("plan", &[]), true)?;
        let a = book.save(&edit("one", &[&start]), true)?;
        let b = book.save(&edit("two", &[&start]), false)?;
        assert_eq!(book.heads("field")?.len(), 2);
        let merged = book.save(&edit("one and two", &[&a, &b]), true)?;
        book.save(&edit("two", &[&start]), false)?;
        assert_eq!(book.heads("field")?, [merged]);
        Ok(())
    }
}
