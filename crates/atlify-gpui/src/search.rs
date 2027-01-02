//! Shared centered title bar search and Unicode-safe result highlighting.
use crate::{AtlifyPalette, MONO_FONT_FAMILY};
use gpui_kit::{component::Icon, *};

const SEARCH_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>"#;

pub fn width(viewport: f32) -> f32 {
    (viewport * 0.36).clamp(200., 320.)
}

/// Coordinates are relative to the caller's title bar. Supply the window
/// midpoint even when the two sets of window controls differ in width.
pub fn trigger(
    p: AtlifyPalette,
    center: f32,
    height: f32,
    width: f32,
    scale: f32,
    placeholder: &'static str,
    key: &'static str,
) -> Stateful<Div> {
    div()
        .id("nav-global-search")
        .absolute()
        .left(px(center - width / 2.))
        .top(px((height - 25. * scale) * 0.5))
        .w(px(width))
        .h(px(25. * scale))
        .occlude()
        .cursor_pointer()
        .px_2p5()
        .rounded(px(7.))
        .bg(p.bg_surface)
        .border_1()
        .border_color(p.border_hairline)
        .hover(move |s| s.bg(p.bg_surface_hover).border_color(p.border_strong))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .min_w_0()
                .child(
                    Icon::empty()
                        .data(SEARCH_SVG)
                        .size(px(12. * scale))
                        .text_color(p.fg_muted),
                )
                .child(
                    div()
                        .text_xs()
                        .line_height(rems(14. / 16.))
                        .text_color(p.fg_muted)
                        .truncate()
                        .child(placeholder),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .h(px(17. * scale))
                .px_1p5()
                .rounded(px(4.))
                .bg(p.bg_canvas)
                .border_1()
                .border_color(p.border_hairline)
                .flex()
                .items_center()
                .justify_center()
                .font_family(MONO_FONT_FAMILY)
                .text_size(rems(10. / 16.))
                .line_height(rems(10. / 16.))
                .text_color(p.fg_muted)
                .child(key),
        )
}

pub fn match_style(p: AtlifyPalette) -> HighlightStyle {
    HighlightStyle {
        color: Some(p.accent_amber),
        ..Default::default()
    }
}

pub fn find_multi_token_ranges(text: &str, query: &str) -> Vec<std::ops::Range<usize>> {
    let mut raw: Vec<std::ops::Range<usize>> = Vec::new();
    for tok in query.split_whitespace() {
        raw.extend(find_match_ranges(text, tok));
    }
    if raw.is_empty() {
        return raw;
    }
    raw.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<std::ops::Range<usize>> = Vec::with_capacity(raw.len());
    for r in raw {
        if let Some(last) = merged.last_mut()
            && r.start <= last.end
        {
            last.end = last.end.max(r.end);
            continue;
        }
        merged.push(r);
    }
    merged
}

pub fn highlighted_inline_text(text: String, query: &str, style: HighlightStyle) -> AnyElement {
    if query.is_empty() {
        return text.into_any_element();
    }
    let ranges = find_multi_token_ranges(&text, query);
    if ranges.is_empty() {
        return text.into_any_element();
    }
    StyledText::new(text)
        .with_highlights(ranges.into_iter().map(move |r| (r, style)))
        .into_any_element()
}

/// Keep search indexing and display ranges consistent for typographic quotes.
pub fn fold_char(ch: char) -> std::char::ToLowercase {
    match ch {
        '’' | '‘' | 'ʼ' | '＇' => '\''.to_lowercase(),
        _ => ch.to_lowercase(),
    }
}

pub fn fold(text: &str) -> String {
    text.chars().flat_map(fold_char).collect()
}

/// Find all non-overlapping case-insensitive byte ranges of `query` inside `text`,
/// guaranteed to fall on valid UTF-8 character boundaries of `text`.
pub fn find_match_ranges(text: &str, query: &str) -> Vec<std::ops::Range<usize>> {
    let q_chars: Vec<char> = query.chars().flat_map(fold_char).collect();
    if q_chars.is_empty() {
        return Vec::new();
    }
    let mut lowered_chars: Vec<char> = Vec::with_capacity(text.len());
    let mut char_to_orig_start: Vec<usize> = Vec::with_capacity(text.len());
    let mut char_to_orig_end: Vec<usize> = Vec::with_capacity(text.len());
    for (byte_idx, ch) in text.char_indices() {
        let byte_end = byte_idx + ch.len_utf8();
        for lc in fold_char(ch) {
            lowered_chars.push(lc);
            char_to_orig_start.push(byte_idx);
            char_to_orig_end.push(byte_end);
        }
    }
    let qlen = q_chars.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + qlen <= lowered_chars.len() {
        if lowered_chars[i..i + qlen] == q_chars[..] {
            let start = char_to_orig_start[i];
            let end = char_to_orig_end[i + qlen - 1];
            if start < end && text.is_char_boundary(start) && text.is_char_boundary(end) {
                out.push(start..end);
            }
            i += qlen;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::find_multi_token_ranges;
    #[test]
    fn apostrophes_match_without_breaking_original_ranges() {
        let text = "🎧 We’re here. WE'RE home.";
        let hits: Vec<_> = find_multi_token_ranges(text, "we're")
            .into_iter()
            .map(|r| &text[r])
            .collect();
        assert_eq!(hits, ["We’re", "WE'RE"]);
        assert_eq!(super::fold("Weʼre"), super::fold("we're"));
    }

    #[test]
    fn terms_merge_and_keep_original_byte_boundaries() {
        let text = "Ås İSTANBUL · Ås";
        let hits: Vec<_> = find_multi_token_ranges(text, "å ås i stan tanbul")
            .into_iter()
            .map(|r| &text[r])
            .collect();
        assert_eq!(hits, ["Ås", "İSTANBUL", "Ås"]);
    }
}
