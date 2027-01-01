//! Shared, opt-in Home settings. The app supplies a blocking operation which
//! runs on the background executor. The view never stores the membership file.
use atlify_heim::{Home, Report};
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
    enabled: bool,
    busy: bool,
    status: String,
    description: &'static str,
    run: Arc<dyn Fn() -> anyhow::Result<Report> + Send + Sync>,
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
        Self {
            home,
            device,
            enabled,
            busy: false,
            status: status.into(),
            description,
            run: Arc::new(run),
        }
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
            .when(self.device.is_none(), |row| {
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
            .child(actions)
    }
}
