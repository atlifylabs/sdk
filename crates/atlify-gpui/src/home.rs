//! Shared, opt-in Home settings. The app supplies a blocking operation which
//! runs on the background executor. The view never stores the membership file.
use atlify_heim::{App as Product, Home, Join, Report};
use gpui_kit::{
    component::{ActiveTheme as _, Disableable as _, Sizable as _, button::Button, h_flex, v_flex},
    prelude::FluentBuilder as _,
    *,
};
use std::{sync::Arc, time::Duration};

pub struct HomeUpdated;
pub struct HomePanel {
    home: Home,
    device: Option<String>,
    qr: Option<Arc<Image>>,
    request: u64,
    extra: Vec<(Product, Home, bool)>,
    enabled: bool,
    busy: bool,
    status: String,
    description: &'static str,
    run: Arc<dyn Fn() -> anyhow::Result<Report> + Send + Sync>,
}
// Group only installed products in the same standard Windows profile. Custom
// data directories (including test profiles) are always single-app.
fn extra_apps(_home: &Home) -> Vec<(Product, Home, bool)> {
    #[cfg(windows)]
    {
        let Some(base) = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from) else {
            return vec![];
        };
        if _home.directory != base.join("Lytt/heim") || _home.app() != Product::Lytt {
            return vec![];
        }
        return [
            (Product::Ark, "Ark", "ark.exe"),
            (Product::Skriv, "Skriv", "skriv.exe"),
        ]
        .into_iter()
        .filter_map(|(app, name, exe)| {
            let folder = base.join(name);
            let profile = Home::new(&folder, app);
            if !base.join("Programs").join(name).join(exe).is_file()
                || profile.directory.exists()
                || folder.is_symlink()
            {
                return None;
            }
            Some((app, profile, false))
        })
        .collect();
    }
    #[cfg(not(windows))]
    {
        vec![]
    }
}

fn home_locator() -> Option<std::path::PathBuf> {
    let dir = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from)?;
    Some(dir.join("Atlify/Home/node.txt")).filter(|p| p.is_file())
}

impl EventEmitter<HomeUpdated> for HomePanel {}
impl HomePanel {
    pub fn new(
        home: Home,
        description: &'static str,
        run: impl Fn() -> anyhow::Result<Report> + Send + Sync + 'static,
        cx: &mut Context<Self>,
    ) -> Self {
        let device = home.device().ok();
        let enabled = home.enabled();
        let status = if home.configured() && device.is_none() {
            "Device key unavailable"
        } else if enabled {
            "Ready"
        } else if device.is_some() {
            "Paused"
        } else {
            "Off"
        };
        cx.spawn(async |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(3)).await;
                let Ok(active) = this.update(cx, |this, cx| {
                    this.start(cx);
                    this.enabled
                }) else {
                    break;
                };
                cx.background_executor()
                    .timer(Duration::from_secs(if active { 57 } else { 87 }))
                    .await;
            }
        })
        .detach();
        let extra = extra_apps(&home);
        Self {
            home,
            device,
            qr: None,
            request: 0,
            extra,
            enabled,
            busy: false,
            status: status.into(),
            description,
            run: Arc::new(run),
        }
    }
    fn join(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.qr.is_some() {
            return;
        }
        if let Some(path) = home_locator() {
            self.request_code(path, cx);
            return;
        }
        let selected = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open public Heim locator".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = selected.await else {
                return;
            };
            if let Some(path) = paths.into_iter().next() {
                let _ = this.update(cx, |this, cx| this.request_code(path, cx));
            }
        })
        .detach();
    }

    fn request_code(&mut self, path: std::path::PathBuf, cx: &mut Context<Self>) {
        let prepare = || -> anyhow::Result<_> {
            anyhow::ensure!(path.metadata()?.len() < 512);
            let mut join = Join::from_locator(&std::fs::read_to_string(&path)?)?;
            join.add(self.home.clone(), false)?;
            for (_, home, _) in self.extra.iter().filter(|(_, _, on)| *on) {
                join.add(home.clone(), true)?;
            }
            let image = Arc::new(Image::from_bytes(ImageFormat::Png, join.png()?));
            let compare = join.fingerprint()?;
            Ok((join, image, compare))
        };
        let Ok((mut join, image, compare)) = prepare() else {
            self.status = "Check the home locator and selected apps".into();
            cx.notify();
            return;
        };
        self.request += 1;
        let id = self.request;
        self.qr = Some(image);
        self.status = format!("Compare {compare}");
        self.busy = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                if !this
                    .update(cx, |this, _| this.request == id)
                    .unwrap_or(false)
                {
                    break;
                }
                let (next, outcome) = cx
                    .background_executor()
                    .spawn(async move {
                        let result = join.check();
                        (join, result)
                    })
                    .await;
                join = next;
                if matches!(outcome, Ok(false)) {
                    continue;
                }
                let _ = this.update(cx, |this, cx| {
                    if this.request != id {
                        return;
                    }
                    this.qr = None;
                    this.busy = false;
                    this.device = this.home.device().ok();
                    this.status = if outcome.is_ok() {
                        "Approved · Sync paused"
                    } else {
                        "Check the home or request a new code"
                    }
                    .into();
                    cx.notify();
                });
                break;
            }
        })
        .detach();
    }
    fn import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let selected = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open private .heim file".into()),
        });
        let home = self.home.clone();
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = selected.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let result = cx
                .background_executor()
                .spawn(async move { home.import_file(&path) })
                .await;
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(id) => {
                        this.device = Some(id);
                        this.status = "Paused · Allow this ID on Heim".into();
                    }
                    Err(_) => this.status = "Check the setup file and its expiry".into(),
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn toggle(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        match self.home.set_enabled(!self.enabled) {
            Ok(()) => {
                self.enabled = self.home.enabled();
                self.status = "Paused".into();
                self.start(cx);
            }
            Err(_) => self.status = "Check profile and device key".into(),
        }
        cx.notify();
    }
    fn start(&mut self, cx: &mut Context<Self>) {
        if self.busy || !self.enabled {
            return;
        }
        self.status = "Checking Heim…".into();
        self.busy = true;
        cx.notify();
        let run = self.run.clone();
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { run() }).await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                this.status = match result {
                    Ok(r) => {
                        cx.emit(HomeUpdated);
                        if r.more {
                            format!("Catching up · {} pending", r.pending)
                        } else {
                            format!("Stored {} · Read {}", r.sent, r.received)
                        }
                    }
                    Err(e) if e.to_string().contains("quota") => {
                        "Storage full · Edits kept locally".into()
                    }
                    Err(_) => "Check Heim and access · Retrying".into(),
                };
                cx.notify();
            });
        })
        .detach();
    }
}
impl Render for HomePanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let title = h_flex()
            .gap_2()
            .justify_between()
            .child(div().font_weight(FontWeight::SEMIBOLD).child("Heim"))
            .child(div().text_xs().text_color(muted).child(self.status.clone()));
        let actions = h_flex()
            .gap_2()
            .flex_wrap()
            .when_some(self.device.clone(), |row, id| {
                row.child(
                    Button::new("home-toggle")
                        .small()
                        .disabled(self.busy)
                        .label(if self.enabled { "Pause" } else { "Enable sync" })
                        .on_click(cx.listener(|this, _, _, cx| this.toggle(cx))),
                )
                .when(self.enabled, |row| {
                    row.child(
                        Button::new("home-now")
                            .small()
                            .disabled(self.busy)
                            .label("Sync now")
                            .on_click(cx.listener(|this, _, _, cx| this.start(cx))),
                    )
                })
                .child(
                    Button::new("home-id")
                        .small()
                        .label("Copy device ID")
                        .tooltip(id.clone())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(id.clone()));
                            this.status = "Device ID copied".into();
                            cx.notify();
                        })),
                )
            })
            .when(self.device.is_none() && self.qr.is_none(), |row| {
                row.child(
                    Button::new("home-join")
                        .small()
                        .disabled(self.busy)
                        .label("Add with phone")
                        .on_click(cx.listener(|this, _, window, cx| this.join(window, cx))),
                )
            })
            .when(self.device.is_none() && self.qr.is_none(), |row| {
                row.child(
                    Button::new("home-import")
                        .small()
                        .label("Import setup file")
                        .on_click(cx.listener(|this, _, w, cx| this.import(w, cx))),
                )
            });
        v_flex()
            .w_full()
            .min_w_0()
            .gap_2()
            .text_sm()
            .child(title)
            .child(div().text_xs().text_color(muted).child(self.description))
            .when(
                self.device.is_none() && !self.busy && !self.extra.is_empty(),
                |panel| {
                    panel
                        .child(
                            div()
                                .text_xs()
                                .child("Optional new, empty collections on this computer"),
                        )
                        .child(h_flex().flex_wrap().gap_2().children(
                            self.extra.iter().enumerate().map(|(index, (app, _, on))| {
                                Button::new(("home-app", index))
                                    .small()
                                    .label(format!(
                                        "{} {}",
                                        if *on { "✓" } else { "+" },
                                        if *app == Product::Ark {
                                            "Ark notes"
                                        } else {
                                            "Skriv drafts"
                                        }
                                    ))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.extra[index].2 = !this.extra[index].2;
                                        cx.notify();
                                    }))
                            }),
                        ))
                },
            )
            .when_some(self.qr.clone(), |panel, qr| {
                panel
                    .child(
                        div()
                            .text_xs()
                            .child("Open Heim on the owner phone. Scan and compare the code."),
                    )
                    .child(img(qr).size(px(228.)).object_fit(ObjectFit::Contain))
                    .child(Button::new("home-cancel").small().label("Cancel").on_click(
                        cx.listener(|this, _, _, cx| {
                            this.qr = None;
                            this.busy = false;
                            this.request += 1;
                            this.status = "Off".into();
                            cx.notify();
                        }),
                    ))
            })
            .child(actions)
    }
}
