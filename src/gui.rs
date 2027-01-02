//! The window: toolbar with search, views and filters, the table of connections, and the
//! inspector that says what the selected connection is.

use crate::addr::{self, Class};
use crate::dns::{Names, Resolver};
use crate::history::{Conn, HISTORY, Tracker};
use crate::identity::{self, Signature, Signer};
use crate::menu::{self, Menu, MenuItem};
use crate::nettop::Key;
use crate::sampler::{self, Ctl, Msg, ProcInfo};
use crate::table::{
    self, Col, Filters, HostRow, Mode, Row, Sort, Sums, View, age_text, host_name, port_text,
    proc_name, proto_text,
};
use crate::whois::{self, Owner};
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// ⌘F
const SEARCH_KEY: egui::KeyboardShortcut =
    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::F);
const ROW_HEIGHT: f32 = 22.0;
/// Seconds a measurement can take, which is also how often the list is renewed.
const INTERVALS: [u64; 3] = [1, 2, 5];
const NOTICE_TIME: Duration = Duration::from_secs(6);
/// Connections listed in the inspector of a process or host.
const LISTED: usize = 200;

const GREEN: egui::Color32 = egui::Color32::from_rgb(0x3C, 0xB4, 0x6E);
const ORANGE: egui::Color32 = egui::Color32::from_rgb(0xE8, 0x9A, 0x3C);
const RED: egui::Color32 = egui::Color32::from_rgb(0xE0, 0x4E, 0x4E);
const BLUE: egui::Color32 = egui::Color32::from_rgb(0x4E, 0x9A, 0xE0);

const RESOLVE_TIP: &str = "Show host names instead of addresses. Each lookup asks this Mac's configured DNS server which name belongs to that address, once per address. Loopback and wildcard addresses are never looked up.";
const WHOIS_TIP: &str = "Runs whois, which sends this address to the registries' WHOIS servers. Nothing is sent until you click.";

/// Something Relay asks a sibling app of the Patina suite to show.
#[derive(Clone, Debug, PartialEq)]
pub enum Link {
    /// The process that owns a connection (Redline).
    Process(i32),
    /// This process, for Contain to act on: Contain asks before it does anything, so Relay
    /// still only reads.
    ContainProcess(i32),
    /// The address at the other end, for Contain to block.
    ContainAddress(String),
}

/// Which sibling apps an item can be inspected in, or sent to.
#[derive(Clone, Copy)]
struct Links {
    redline: bool,
    contain: bool,
}

/// What the inspector is on.
#[derive(Clone, Debug, PartialEq)]
enum Sel {
    Conn(Key),
    Proc(i32),
    /// A row of the By remote host view, by the name it is listed under.
    Host(String),
}

/// What the actions act on, taken from the selection or a right-clicked row.
#[derive(Clone, Debug, Default, PartialEq)]
struct Target {
    pid: Option<i32>,
    /// The executable of that process; empty when unknown.
    path: String,
    /// The remote address; for a listening socket the one it listens on.
    addr: Option<IpAddr>,
    host: Option<String>,
    port: Option<u16>,
    /// The public address at the other end, which whois can be asked about.
    owner: Option<IpAddr>,
    /// The address at the other end that Contain could block: none for a listening socket,
    /// and never this Mac itself (loopback) or no address at all.
    peer: Option<IpAddr>,
}

impl Target {
    /// "example.com:443", "[2001:db8::1]:443".
    fn host_port(&self) -> Option<String> {
        let (addr, port) = (self.addr?, self.port?);
        Some(match (&self.host, addr) {
            (Some(host), _) => format!("{host}:{port}"),
            (None, IpAddr::V6(a)) => format!("[{a}]:{port}"),
            (None, IpAddr::V4(a)) => format!("{a}:{port}"),
        })
    }
}

#[derive(Clone)]
enum Action {
    Select(Sel),
    Toggle(i32),
    Reveal(String),
    Copy(String),
    Sign(String),
    Redline(i32),
    Whois(IpAddr),
    Contain {
        pid: Option<i32>,
        addr: Option<IpAddr>,
    },
}

/// None while whois runs.
type WhoisState = Option<Result<Owner, String>>;

const WHOIS_LABEL: &str = "Who Owns This Address?";

/// One thing that can be done to the selected item: its menu id, its label, and what it does;
/// no action when it does not apply to this item.
struct ItemAction {
    id: &'static str,
    label: &'static str,
    action: Option<Action>,
}

/// Everything that can be done to one item, in order, None for a separator. The Connection
/// menu, the right-click menu of a row and the inspector's buttons are all made from this.
fn item_actions(
    t: &Target,
    links: Links,
    whois: &HashMap<IpAddr, WhoisState>,
) -> Vec<Option<ItemAction>> {
    let item = |id, label, action| Some(ItemAction { id, label, action });
    let mut items = vec![
        item(
            "connection.copy_address",
            "Copy Address",
            t.addr.map(|a| Action::Copy(a.to_string())),
        ),
        item(
            "connection.copy_host",
            "Copy Host Name",
            t.host.clone().map(Action::Copy),
        ),
        item(
            "connection.copy_host_port",
            "Copy as host:port",
            t.host_port().map(Action::Copy),
        ),
        None,
        item(
            "connection.whois",
            WHOIS_LABEL,
            // Once asked, the answer is in the inspector.
            t.owner
                .filter(|a| !whois.contains_key(a))
                .map(Action::Whois),
        ),
        None,
        item(
            "connection.redline",
            "Inspect in Redline",
            t.pid.filter(|_| links.redline).map(Action::Redline),
        ),
        item(
            "connection.reveal",
            "Reveal Process in Finder",
            (!t.path.is_empty()).then(|| Action::Reveal(t.path.clone())),
        ),
    ];
    if links.contain {
        // Both go: the user picks in Contain what, if anything, to do.
        items.extend([
            None,
            item(
                "connection.contain",
                "Contain…",
                (t.pid.is_some() || t.peer.is_some()).then_some(Action::Contain {
                    pid: t.pid,
                    addr: t.peer,
                }),
            ),
        ]);
    }
    items
}

/// The right-click menu of a row; true when an item was clicked.
fn item_menu(ui: &mut egui::Ui, list: Vec<Option<ItemAction>>, actions: &mut Vec<Action>) -> bool {
    let mut clicked = false;
    for entry in list {
        match entry {
            None => {
                ui.separator();
            }
            Some(a) => {
                let button = ui.add_enabled(a.action.is_some(), egui::Button::new(a.label));
                if button.clicked()
                    && let Some(action) = a.action
                {
                    actions.push(action);
                    clicked = true;
                }
            }
        }
    }
    clicked
}

pub struct App {
    /// Inside the Patina window: links go to the host instead of launching another app.
    embedded: bool,
    /// Says, when served as a module, which links the Patina reads.
    ctx: egui::Context,
    links: Vec<Link>,
    /// The section is the one on screen; measuring stops while it is not.
    active: bool,
    ctl: Ctl,
    rx: Receiver<Msg>,
    tracker: Tracker,
    procs: HashMap<i32, ProcInfo>,
    /// A sample has arrived.
    ready: bool,
    /// The last run of nettop gave nothing.
    failed: bool,
    resolver: Resolver,
    /// Look up and show host names.
    resolve: bool,
    rows: Vec<Row>,
    hosts: Vec<HostRow>,
    rows_dirty: bool,
    query: String,
    focus_search: bool,
    /// Only the connections of this process.
    pid: Option<i32>,
    mode: Mode,
    filters: Filters,
    grouped: bool,
    sort: Sort,
    /// Processes the user folded.
    folded: HashSet<i32>,
    selected: Option<Sel>,
    scroll_to: Option<usize>,
    interval: u64,
    /// Since when the user has the table frozen: ages stop there too.
    paused: Option<Instant>,
    /// Down plus up over everything, for the sparkline in the toolbar.
    net_history: VecDeque<f32>,
    /// Signature per executable path; None while codesign runs.
    sigs: HashMap<String, Option<Signature>>,
    sig_tx: Sender<(String, Signature)>,
    sig_rx: Receiver<(String, Signature)>,
    /// Only addresses the user asked about.
    whois: HashMap<IpAddr, WhoisState>,
    whois_tx: Sender<(IpAddr, Result<Owner, String>)>,
    whois_rx: Receiver<(IpAddr, Result<Owner, String>)>,
    notice: Option<(String, Instant)>,
    redline: Option<PathBuf>,
    /// The view and the width its table's columns were last fitted to.
    fitted: Option<(Mode, i32)>,
}

/// The standalone window. `start` is what was typed after `relay`: a pid to show the
/// connections of, or anything else to search for.
pub fn run(start: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Relay")
            .with_inner_size([1500.0, 900.0])
            .with_min_inner_size([900.0, 500.0])
            .with_app_id("relay")
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/relay.png"))
                    .expect("bundled icon is a valid png"),
            ),
        ..Default::default()
    };
    eframe::run_native(
        "Relay",
        opts,
        Box::new(move |cc| {
            let mut app = App::start(&cc.egui_ctx, false);
            match start {
                Some(text) if text.parse::<i32>().is_ok() => app.show_pid(text.parse::<i32>().ok()),
                Some(text) => app.show_search(&text),
                None => {}
            }
            let bar = menu::Native::new(&cc.egui_ctx);
            Ok(Box::new(Window(app, bar, Suite::default())))
        }),
    )?;
    Ok(())
}

/// The app as the only thing in its own window, with the way to the rest of the suite in the
/// application menu.
struct Window(App, menu::Native, Suite);

/// Whether the suite window is open, and the bundles found when it opened.
#[derive(Default)]
struct Suite {
    open: bool,
    found: Option<Vec<Option<std::path::PathBuf>>>,
}

impl eframe::App for Window {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        for id in self.1.clicked() {
            if id == crate::suite::MENU_ID {
                self.2.open = true;
            } else {
                self.0.menu_action(ctx, &id);
            }
        }
        self.0.logic(ctx, true);
        self.1
            .set("Relay", &crate::suite::with_menu("Relay", self.0.menus()));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.0.ui(ui);
        let ctx = ui.ctx().clone();
        crate::suite::window(&ctx, &mut self.2.open, "Relay", &mut self.2.found);
    }
}

impl App {
    /// For use inside another window (the Patina suite): links to sibling apps are handed to
    /// the host through `take_links` instead of launching them, and measuring stops while
    /// the section is not on screen.
    pub fn embedded(ctx: &egui::Context) -> Self {
        Self::start(ctx, true)
    }

    fn start(ctx: &egui::Context, embedded: bool) -> Self {
        let wake = ctx.clone();
        let (ctl, rx) = sampler::spawn(move || wake.request_repaint());
        let wake = ctx.clone();
        let resolver = Resolver::start(move || wake.request_repaint());
        let mut app = App::new(ctl, rx, resolver);
        app.ctx = ctx.clone();
        app.embedded = embedded;
        app
    }

    /// Search for this text (a host, address, port or process name).
    pub fn show_search(&mut self, text: &str) {
        self.query = text.to_string();
        self.rows_dirty = true;
    }

    /// Show only the connections of this process; None shows everything again.
    pub fn show_pid(&mut self, pid: impl Into<Option<i32>>) {
        self.pid = pid.into();
        if let Some(pid) = self.pid {
            // Its connections are what was asked for: not folded away.
            self.folded.remove(&pid);
        }
        self.rows_dirty = true;
    }

    /// The menus for the state the app is in now: Relay shows them in the macOS menu bar,
    /// and so does Patina while this section is on screen.
    pub fn menus(&self) -> Vec<Menu> {
        let item = MenuItem::action;
        let f = self.filters;
        let mut view = vec![
            item("view.connections", "Connections").checked(self.mode == Mode::Connections),
            item("view.listening", "Listening Ports").checked(self.mode == Mode::Listening),
            item("view.hosts", "By Remote Host").checked(self.mode == Mode::Hosts),
            MenuItem::Separator,
            item("view.grouped", "Group by Process").checked(self.grouped),
            MenuItem::Separator,
            item("view.show.loopback", "Show Loopback").checked(f.loopback),
            item("view.show.lan", "Show Local Network").checked(f.lan),
            item("view.show.idle", "Show Idle").checked(f.idle),
            item("view.show.apple", "Show Apple Processes").checked(f.apple),
            item("view.show.closed", "Show Closed").checked(f.closed),
            item("view.show_all", "Show All").enabled(f != Filters::ALL),
            item("view.reset_filters", "Reset Filters").enabled(f != Filters::default()),
            MenuItem::Separator,
            item("view.resolve", "Resolve Names").checked(self.resolve),
            item("view.paused", "Pause").checked(self.paused.is_some()),
            MenuItem::Submenu(Menu {
                title: "Update Every".to_string(),
                items: INTERVALS
                    .iter()
                    .map(|&secs| {
                        item(&format!("view.interval.{secs}"), &format!("{secs} s"))
                            .checked(self.interval == secs)
                    })
                    .collect(),
            }),
            MenuItem::Separator,
            item("view.find", "Find…").shortcut(SEARCH_KEY),
        ];
        if self.pid.is_some() {
            view.push(item("view.everything", "Show Every Process Again"));
        }
        let connection = self
            .selected_actions()
            .into_iter()
            .map(|entry| match entry {
                Some(a) => item(a.id, a.label).enabled(a.action.is_some()),
                None => MenuItem::Separator,
            })
            .collect();
        vec![
            Menu {
                title: "View".to_string(),
                items: view,
            },
            Menu {
                title: "Connection".to_string(),
                items: connection,
            },
        ]
    }

    /// Does what the menu item with this id does. Unknown ids are ignored.
    pub fn menu_action(&mut self, ctx: &egui::Context, id: &str) {
        let mut action = None;
        match id {
            "view.connections" => self.set_mode(Mode::Connections),
            "view.listening" => self.set_mode(Mode::Listening),
            "view.hosts" => self.set_mode(Mode::Hosts),
            "view.grouped" => self.grouped = !self.grouped,
            "view.show.loopback" => self.filters.loopback = !self.filters.loopback,
            "view.show.lan" => self.filters.lan = !self.filters.lan,
            "view.show.idle" => self.filters.idle = !self.filters.idle,
            "view.show.apple" => self.filters.apple = !self.filters.apple,
            "view.show.closed" => self.filters.closed = !self.filters.closed,
            "view.show_all" => self.filters = Filters::ALL,
            "view.reset_filters" => self.filters = Filters::default(),
            "view.resolve" => self.set_resolve(!self.resolve),
            "view.paused" => self.set_paused(self.paused.is_none()),
            "view.find" => self.focus_search = true,
            "view.everything" => self.show_pid(None),
            other if other.starts_with("connection.") => {
                action = self
                    .selected_actions()
                    .into_iter()
                    .flatten()
                    .find(|a| a.id == other)
                    .and_then(|a| a.action);
            }
            other => {
                if let Some(secs) = other
                    .strip_prefix("view.interval.")
                    .and_then(|s| s.parse().ok())
                    .filter(|secs| INTERVALS.contains(secs))
                {
                    self.interval = secs;
                    self.ctl.interval(secs);
                }
            }
        }
        self.rows_dirty = true;
        if let Some(action) = action {
            self.apply(action, ctx);
        }
    }

    /// The requests for sibling apps raised since the last call.
    pub fn take_links(&mut self) -> Vec<Link> {
        std::mem::take(&mut self.links)
    }

    /// Background work for every frame. Keyboard shortcuts are only handled when `active`:
    /// the section is the one on screen.
    pub fn logic(&mut self, ctx: &egui::Context, active: bool) {
        if active != self.active {
            self.active = active;
            self.measure();
        }
        self.poll();
        if active {
            self.keys(ctx);
            // The ages count on between samples.
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        if self.rows_dirty {
            self.rebuild_rows();
        }
    }

    /// Draws the whole app into `ui`.
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut actions: Vec<Action> = Vec::new();
        self.top_bar(ui);
        self.status_bar(ui);
        self.inspector(ui, &mut actions);
        egui::CentralPanel::default().show(ui, |ui| {
            if self.mode == Mode::Hosts {
                self.host_table(ui, &mut actions);
            } else {
                self.table(ui, &mut actions);
            }
        });
        for a in actions {
            self.apply(a, &ctx);
        }
    }

    fn new(ctl: Ctl, rx: Receiver<Msg>, resolver: Resolver) -> Self {
        let (sig_tx, sig_rx) = mpsc::channel();
        let (whois_tx, whois_rx) = mpsc::channel();
        App {
            embedded: false,
            ctx: egui::Context::default(),
            links: Vec::new(),
            active: true,
            ctl,
            rx,
            tracker: Tracker::default(),
            procs: HashMap::new(),
            ready: false,
            failed: false,
            resolver,
            resolve: true,
            rows: Vec::new(),
            hosts: Vec::new(),
            rows_dirty: false,
            query: String::new(),
            focus_search: false,
            pid: None,
            mode: Mode::Connections,
            filters: Filters::default(),
            grouped: true,
            sort: Sort::RATE,
            folded: HashSet::new(),
            selected: None,
            scroll_to: None,
            interval: 2,
            paused: None,
            net_history: VecDeque::new(),
            sigs: HashMap::new(),
            sig_tx,
            sig_rx,
            whois: HashMap::new(),
            whois_tx,
            whois_rx,
            notice: None,
            redline: find_redline(),
            fitted: None,
        }
    }

    /// Tell the sampler whether anyone is looking.
    fn measure(&mut self) {
        let stop = self.paused.is_some() || !self.active;
        self.ctl.pause(stop);
        if stop {
            self.tracker.interrupted();
        }
    }

    fn set_paused(&mut self, paused: bool) {
        self.paused = paused.then(Instant::now);
        self.measure();
    }

    /// The time the ages in the window are counted to.
    fn now(&self) -> Instant {
        self.paused.unwrap_or_else(Instant::now)
    }

    fn set_resolve(&mut self, resolve: bool) {
        self.resolve = resolve;
        if resolve {
            self.ask_names();
        }
        self.rows_dirty = true;
    }

    fn set_mode(&mut self, mode: Mode) {
        if self.mode != mode {
            self.mode = mode;
            // What is selected in one view is not a row of another.
            self.selected = None;
            if self
                .sort
                .col
                .is_some_and(|c| !table::columns(mode).contains(&c))
            {
                self.sort = Sort::RATE;
            }
            self.rows_dirty = true;
        }
    }

    fn links(&self) -> Links {
        Links {
            redline: self.embedded || self.redline.is_some(),
            // Contain takes no target from a command line, so on its own there is nothing to
            // send; a Patina older than revision 2 would drop the links.
            contain: self.embedded && crate::module::revision(&self.ctx).is_none_or(|r| r >= 2),
        }
    }

    fn names(&self) -> Option<&Names> {
        self.resolve.then(|| self.resolver.names())
    }

    fn poll(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            // A sample that was on its way when the pause began: the list stays as it is.
            if self.paused.is_some() || !self.active {
                continue;
            }
            match msg {
                Msg::Sample(sample, procs) => {
                    self.tracker.update(&sample, Instant::now());
                    self.procs.extend(procs);
                    // A process is remembered for as long as a connection of it is listed.
                    let listed: HashSet<i32> =
                        self.tracker.conns.iter().map(|c| c.key.pid).collect();
                    self.procs.retain(|pid, _| listed.contains(pid));
                    self.folded.retain(|pid| listed.contains(pid));
                    let (down, up) = self.tracker.total_rate();
                    push(&mut self.net_history, down + up);
                    self.ready = true;
                    self.failed = false;
                    self.forget_gone();
                    if self.resolve {
                        self.ask_names();
                    }
                    self.rows_dirty = true;
                }
                Msg::Failed => self.failed = true,
            }
        }
        if self.resolver.poll() {
            self.rows_dirty = true;
        }
        while let Ok((path, sig)) = self.sig_rx.try_recv() {
            self.sigs.insert(path, Some(sig));
        }
        while let Ok((addr, owner)) = self.whois_rx.try_recv() {
            self.whois.insert(addr, Some(owner));
        }
        if self
            .notice
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() > NOTICE_TIME)
        {
            self.notice = None;
        }
    }

    /// Queue a lookup for every remote address that can have a name and was not asked yet.
    fn ask_names(&mut self) {
        for c in &self.tracker.conns {
            if let Some(a) = c.key.remote.addr.filter(|&a| addr::resolvable(a)) {
                self.resolver.request(a);
            }
        }
    }

    /// Drop the selection when what it was on is no longer known.
    fn forget_gone(&mut self) {
        let gone = match &self.selected {
            Some(Sel::Conn(key)) => !self.tracker.conns.iter().any(|c| c.key == *key),
            Some(Sel::Proc(pid)) => !self.procs.contains_key(pid),
            Some(Sel::Host(_)) | None => false,
        };
        if gone {
            let what = match self.selected.take() {
                Some(Sel::Proc(pid)) => format!("Process {pid} has no connections left"),
                _ => "The selected connection closed more than 30 s ago".to_string(),
            };
            self.note(what);
        }
    }

    fn note(&mut self, text: String) {
        self.notice = Some((text, Instant::now()));
    }

    fn rebuild_rows(&mut self) {
        self.rows_dirty = false;
        let tokens: Vec<String> = self
            .query
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        let view = View {
            mode: self.mode,
            filters: self.filters,
            tokens: &tokens,
            pid: self.pid,
            grouped: self.grouped,
            sort: self.sort,
            folded: &self.folded,
            names: self.resolve.then(|| self.resolver.names()),
        };
        if self.mode == Mode::Hosts {
            let hosts = table::build_hosts(&self.tracker.conns, &self.procs, &view);
            self.hosts = hosts;
            self.rows.clear();
            // A host that got its name is listed under the name from then on.
            if let Some(Sel::Host(host)) = &self.selected
                && !self.hosts.iter().any(|h| h.host == *host)
            {
                self.selected = None;
            }
        } else {
            let rows = table::build_rows(&self.tracker.conns, &self.procs, &view);
            self.rows = rows;
            self.hosts.clear();
        }
    }

    fn click_sort(&mut self, col: Col) {
        self.sort = if self.sort.col == Some(col) {
            Sort {
                col: Some(col),
                desc: !self.sort.desc,
            }
        } else {
            Sort {
                col: Some(col),
                desc: col.numeric(),
            }
        };
        self.rows_dirty = true;
    }

    /// What row `i` of the table on screen selects.
    fn row_sel(&self, i: usize) -> Option<Sel> {
        if self.mode == Mode::Hosts {
            return self.hosts.get(i).map(|h| Sel::Host(h.host.clone()));
        }
        Some(match self.rows.get(i)? {
            Row::Proc { pid, .. } => Sel::Proc(*pid),
            Row::Conn { idx, .. } => Sel::Conn(self.tracker.conns.get(*idx)?.key),
        })
    }

    fn move_selection(&mut self, down: bool) {
        let len = if self.mode == Mode::Hosts {
            self.hosts.len()
        } else {
            self.rows.len()
        };
        if len == 0 {
            return;
        }
        let at = self
            .selected
            .as_ref()
            .and_then(|sel| (0..len).find(|&i| self.row_sel(i).as_ref() == Some(sel)));
        let next = match (at, down) {
            (None, _) => 0,
            (Some(i), true) => (i + 1).min(len - 1),
            (Some(i), false) => i.saturating_sub(1),
        };
        self.scroll_to = Some(next);
        self.selected = self.row_sel(next);
    }

    /// What can be done to the selection: the Connection menu.
    fn selected_actions(&self) -> Vec<Option<ItemAction>> {
        let t = self.target().unwrap_or_default();
        item_actions(&t, self.links(), &self.whois)
    }

    /// What the menu actions act on: the selection.
    fn target(&self) -> Option<Target> {
        target_of(
            self.selected.as_ref()?,
            &self.tracker.conns,
            &self.procs,
            &self.hosts,
            self.names(),
        )
    }

    fn apply(&mut self, action: Action, ctx: &egui::Context) {
        match action {
            Action::Select(sel) => self.selected = Some(sel),
            Action::Toggle(pid) => {
                if !self.folded.remove(&pid) {
                    self.folded.insert(pid);
                }
                self.rows_dirty = true;
            }
            Action::Reveal(path) => {
                spawn_quiet(Command::new("/usr/bin/open").arg("-R").arg(path));
            }
            Action::Copy(text) => ctx.copy_text(text),
            Action::Sign(path) => {
                if !self.sigs.contains_key(&path) {
                    self.sigs.insert(path.clone(), None);
                    let (tx, ctx) = (self.sig_tx.clone(), ctx.clone());
                    std::thread::spawn(move || {
                        let sig = identity::signature(&path);
                        let _ = tx.send((path, sig));
                        ctx.request_repaint();
                    });
                }
            }
            Action::Redline(pid) if self.embedded => self.links.push(Link::Process(pid)),
            Action::Contain { pid, addr } => {
                self.links.extend(pid.map(Link::ContainProcess));
                self.links
                    .extend(addr.map(|a| Link::ContainAddress(a.to_string())));
            }
            Action::Redline(pid) => {
                if let Some(app) = &self.redline {
                    // -n: a Redline that is already open would ignore the pid.
                    spawn_quiet(
                        Command::new("/usr/bin/open")
                            .arg("-n")
                            .arg("-a")
                            .arg(app)
                            .arg("--args")
                            .arg(pid.to_string()),
                    );
                }
            }
            Action::Whois(addr) => {
                if let std::collections::hash_map::Entry::Vacant(slot) = self.whois.entry(addr) {
                    slot.insert(None);
                    let (tx, ctx) = (self.whois_tx.clone(), ctx.clone());
                    std::thread::spawn(move || {
                        let _ = tx.send((addr, whois::run(addr)));
                        ctx.request_repaint();
                    });
                }
            }
        }
    }

    fn keys(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|i| i.consume_shortcut(&SEARCH_KEY)) {
            self.focus_search = true;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.query.is_empty() {
                self.selected = None;
            } else {
                self.show_search("");
            }
        }
        if ctx.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
            self.move_selection(true);
        }
        if ctx.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
            self.move_selection(false);
        }
    }
}

/// An address at the other end that could be blocked, as Contain should read it.
fn peer(addr: IpAddr) -> Option<IpAddr> {
    let addr = addr.to_canonical();
    (!matches!(addr::classify(addr), Class::Loopback | Class::Unspecified)).then_some(addr)
}

fn target_of(
    sel: &Sel,
    conns: &[Conn],
    procs: &HashMap<i32, ProcInfo>,
    hosts: &[HostRow],
    names: Option<&Names>,
) -> Option<Target> {
    let path = |pid: i32| procs.get(&pid).map_or(String::new(), |p| p.path.clone());
    Some(match sel {
        Sel::Conn(key) => {
            let c = conns.iter().find(|c| c.key == *key)?;
            let (addr, port) = if c.listening() {
                (c.key.local.addr, c.key.local.port)
            } else {
                (c.key.remote.addr, c.key.remote.port)
            };
            Target {
                pid: Some(key.pid),
                path: path(key.pid),
                addr,
                host: addr.and_then(|a| host_name(a, names)).map(str::to_string),
                port,
                owner: c
                    .key
                    .remote
                    .addr
                    .filter(|a| addr::classify(*a) == Class::Public),
                peer: c.key.remote.addr.and_then(peer),
            }
        }
        Sel::Proc(pid) => Target {
            pid: Some(*pid),
            path: path(*pid),
            ..Target::default()
        },
        Sel::Host(host) => {
            let h = hosts.iter().find(|h| h.host == *host)?;
            Target {
                addr: h.addrs.first().copied(),
                host: h.named.then(|| h.host.clone()),
                owner: h
                    .addrs
                    .first()
                    .copied()
                    .filter(|a| addr::classify(*a) == Class::Public),
                peer: h.addrs.first().copied().and_then(peer),
                ..Target::default()
            }
        }
    })
}

// MARK: panels

impl App {
    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let hint = format!("Search  {}", ui.ctx().format_shortcut(&SEARCH_KEY));
        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(5.0);
            ui.horizontal(|ui| {
                let search = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.query)
                            .hint_text(hint)
                            .desired_width(210.0),
                    )
                    .on_hover_text(
                        "Process, pid, host, address, port, port name, protocol, state or interface; every word must match",
                    );
                if std::mem::take(&mut self.focus_search) {
                    search.request_focus();
                }
                if search.changed() {
                    self.rows_dirty = true;
                }
                if let Some(pid) = self.pid {
                    let name = proc_name(&self.procs, pid);
                    let chip = if name == "?" {
                        format!("PID {pid}  ×")
                    } else {
                        format!("{name} {pid}  ×")
                    };
                    if ui
                        .selectable_label(true, chip)
                        .on_hover_text(
                            "Only the connections of this process. Click to list everything again.",
                        )
                        .clicked()
                    {
                        self.show_pid(None);
                    }
                }
                ui.separator();
                let mut mode = self.mode;
                ui.selectable_value(&mut mode, Mode::Connections, "Connections")
                    .on_hover_text("Every socket that has another end");
                ui.selectable_value(&mut mode, Mode::Listening, "Listening ports")
                    .on_hover_text(
                        "Sockets with no other end: TCP ports waiting for a connection and UDP ports anyone can send to",
                    );
                ui.selectable_value(&mut mode, Mode::Hosts, "By remote host")
                    .on_hover_text("The connections added up per host at the other end");
                self.set_mode(mode);
                ui.separator();
                ui.add_enabled_ui(self.mode != Mode::Hosts, |ui| {
                    if ui
                        .toggle_value(&mut self.grouped, "Group by process")
                        .on_hover_text(
                            "List each process with its connections under it; a folded process shows their total. Search results are a flat list.",
                        )
                        .changed()
                    {
                        self.rows_dirty = true;
                    }
                });
                ui.separator();
                let before = self.interval;
                egui::ComboBox::from_id_salt("interval")
                    .selected_text(format!("Every {} s", self.interval))
                    .width(90.0)
                    .show_ui(ui, |ui| {
                        for secs in INTERVALS {
                            ui.selectable_value(
                                &mut self.interval,
                                secs,
                                format!("Every {secs} s"),
                            );
                        }
                    });
                if before != self.interval {
                    self.ctl.interval(self.interval);
                }
                let mut paused = self.paused.is_some();
                if ui
                    .toggle_value(&mut paused, "Pause")
                    .on_hover_text("Freeze the table to read it; nothing is measured meanwhile")
                    .changed()
                {
                    self.set_paused(paused);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.ready || ui.available_width() < 250.0 {
                        return;
                    }
                    let (down, up) = self.tracker.total_rate();
                    let peak = self.net_history.iter().copied().fold(1024.0, f32::max);
                    ui.monospace(format!("↓ {}  ↑ {}", rate(down as f64), rate(up as f64)))
                        .on_hover_text("Down and up over every connection, hidden ones too");
                    sparkline(ui, egui::vec2(56.0, 18.0), &self.net_history, peak, BLUE);
                });
            });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.weak("Show");
                let before = (self.filters, self.resolve);
                let f = &mut self.filters;
                // A listening socket has no other end to be near or far, and counts no bytes.
                ui.add_enabled_ui(self.mode != Mode::Listening, |ui| {
                    ui.toggle_value(&mut f.loopback, "Loopback")
                        .on_hover_text("Connections of this Mac with itself (127.0.0.1, ::1)");
                    ui.toggle_value(&mut f.lan, "Local network").on_hover_text(
                        "Connections to private addresses (home or office network, VPN, link-local) and multicast",
                    );
                    ui.toggle_value(&mut f.idle, "Idle")
                        .on_hover_text("Connections that have not carried a single byte");
                });
                ui.toggle_value(&mut f.apple, "Apple processes")
                    .on_hover_text("Processes that run from the system's own folders: part of macOS");
                ui.toggle_value(&mut f.closed, "Closed").on_hover_text(
                    "Connections that ended in the last 30 seconds, greyed out",
                );
                if ui
                    .add_enabled(*f != Filters::ALL, egui::Button::new("Show all"))
                    .on_hover_text("Hide nothing")
                    .clicked()
                {
                    *f = Filters::ALL;
                }
                if ui
                    .add_enabled(*f != Filters::default(), egui::Button::new("Reset filters"))
                    .on_hover_text("Back to what Relay starts with: loopback and idle hidden")
                    .clicked()
                {
                    *f = Filters::default();
                }
                ui.separator();
                let mut resolve = self.resolve;
                ui.toggle_value(&mut resolve, "Resolve names")
                    .on_hover_text(RESOLVE_TIP);
                if resolve != self.resolve {
                    self.set_resolve(resolve);
                }
                if before != (self.filters, self.resolve) {
                    self.rows_dirty = true;
                }
            });
            ui.add_space(5.0);
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                if self.ready {
                    let open = || self.tracker.conns.iter().filter(|c| c.closed.is_none());
                    let procs: HashSet<i32> = open().map(|c| c.key.pid).collect();
                    let listening = open().filter(|c| c.listening()).count();
                    let rows = if self.mode == Mode::Hosts {
                        self.hosts.len()
                    } else {
                        self.rows.len()
                    };
                    ui.label(format!(
                        "{} processes · {} connections · {} listening ports · {} rows",
                        count(procs.len() as u64),
                        count((open().count() - listening) as u64),
                        count(listening as u64),
                        count(rows as u64),
                    ));
                    let waiting = self.resolver.waiting();
                    if self.resolve && waiting > 0 {
                        ui.weak(format!("· looking up {waiting} names"));
                    }
                }
                if self.failed {
                    ui.colored_label(RED, "· nettop gave no answer; trying again");
                }
                if self.paused.is_some() {
                    ui.colored_label(ORANGE, "· paused");
                }
                if let Some((text, _)) = &self.notice {
                    ui.colored_label(RED, format!("· {text}"));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.weak(format!("Relay {VERSION}"));
                });
            });
        });
    }

    /// The message instead of a table; true when one was shown.
    fn nothing_to_list(&self, ui: &mut egui::Ui, rows: usize) -> bool {
        let text = if !self.ready {
            if self.failed {
                "nettop could not be run"
            } else {
                "Measuring connections…"
            }
        } else if rows > 0 {
            return false;
        } else if !self.query.trim().is_empty() {
            "Nothing matches the search"
        } else if self.pid.is_some() {
            "This process has nothing to list here"
        } else if self.filters == Filters::ALL {
            "Nothing to list"
        } else {
            "Nothing to list with these filters: try Show all"
        };
        ui.centered_and_justified(|ui| {
            ui.weak(text);
        });
        true
    }

    fn table(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if self.nothing_to_list(ui, self.rows.len()) {
            return;
        }
        let names = self.resolve.then(|| self.resolver.names());
        let (conns, procs, rows, hosts) =
            (&self.tracker.conns, &self.procs, &self.rows, &self.hosts);
        let (sort, selected, mode, links, whois) = (
            self.sort,
            self.selected.as_ref(),
            self.mode,
            self.links(),
            &self.whois,
        );
        let now = self.now();
        let mut header_clicks: Vec<Col> = Vec::new();
        // The widest column takes what is left: the remote end, or the local one when
        // there is no remote.
        let wide = if mode == Mode::Listening {
            Col::Local
        } else {
            Col::Remote
        };
        let (mut builder, shown) = fitted_table(&mut self.fitted, ui, mode, wide);
        let cols = shown.as_slice();
        if let Some(row) = self.scroll_to.take() {
            builder = builder.scroll_to_row(row, None);
        }
        builder
            .header(24.0, |mut h| {
                for &col in cols {
                    h.col(|ui| {
                        if header_button(ui, col, sort).clicked() {
                            header_clicks.push(col);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                    let sel = match &rows[row.index()] {
                        Row::Proc { pid, .. } => Sel::Proc(*pid),
                        Row::Conn { idx, .. } => Sel::Conn(conns[*idx].key),
                    };
                    row.set_selected(selected == Some(&sel));
                    match &rows[row.index()] {
                        Row::Proc {
                            pid,
                            conns: n,
                            open,
                            sums,
                            oldest,
                        } => {
                            let info = procs.get(pid);
                            for &col in cols {
                                row.col(|ui| match col {
                                    Col::Process => {
                                        let arrow = if *open { "▾" } else { "▸" };
                                        if ui
                                            .add(egui::Button::new(arrow).frame(false).small())
                                            .clicked()
                                        {
                                            actions.push(Action::Toggle(*pid));
                                        }
                                        let name =
                                            egui::RichText::new(proc_name(procs, *pid)).strong();
                                        let path = info.map_or("", |p| p.path.as_str());
                                        name_and_pid(ui, name, Some(*pid), path);
                                    }
                                    Col::Remote | Col::Local if col == wide => {
                                        let what = match (mode, *n) {
                                            (Mode::Listening, 1) => "1 port".to_string(),
                                            (Mode::Listening, n) => format!("{n} ports"),
                                            (_, 1) => "1 connection".to_string(),
                                            (_, n) => format!("{n} connections"),
                                        };
                                        ui.add(
                                            egui::Label::new(egui::RichText::new(what).weak())
                                                .truncate(),
                                        );
                                    }
                                    Col::Age => number(
                                        ui,
                                        age_text(now.saturating_duration_since(*oldest), false),
                                        true,
                                    ),
                                    _ => sum_cell(ui, col, sums),
                                });
                            }
                            if row.response().double_clicked() {
                                actions.push(Action::Toggle(*pid));
                            }
                        }
                        Row::Conn { idx, nested } => {
                            let c = &conns[*idx];
                            let cell = Cell {
                                c,
                                name: proc_name(procs, c.key.pid),
                                path: procs.get(&c.key.pid).map_or("", |p| p.path.as_str()),
                                host: c.key.remote.addr.and_then(|a| host_name(a, names)),
                                nested: *nested,
                                now,
                            };
                            for &col in cols {
                                row.col(|ui| conn_cell(ui, col, &cell));
                            }
                        }
                    }
                    let resp = row.response();
                    if resp.clicked() || resp.secondary_clicked() {
                        actions.push(Action::Select(sel.clone()));
                    }
                    resp.context_menu(|ui| {
                        if let Some(t) = target_of(&sel, conns, procs, hosts, names)
                            && item_menu(ui, item_actions(&t, links, whois), actions)
                        {
                            ui.close();
                        }
                    });
                });
            });
        for col in header_clicks {
            self.click_sort(col);
        }
    }

    fn host_table(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if self.nothing_to_list(ui, self.hosts.len()) {
            return;
        }
        let names = self.resolve.then(|| self.resolver.names());
        let (conns, procs, hosts) = (&self.tracker.conns, &self.procs, &self.hosts);
        let (sort, selected, links, whois) =
            (self.sort, self.selected.as_ref(), self.links(), &self.whois);
        let mut header_clicks: Vec<Col> = Vec::new();
        let (mut builder, shown) = fitted_table(&mut self.fitted, ui, Mode::Hosts, Col::Host);
        let cols = shown.as_slice();
        if let Some(row) = self.scroll_to.take() {
            builder = builder.scroll_to_row(row, None);
        }
        builder
            .header(24.0, |mut h| {
                for &col in cols {
                    h.col(|ui| {
                        if header_button(ui, col, sort).clicked() {
                            header_clicks.push(col);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, hosts.len(), |mut row| {
                    let h = &hosts[row.index()];
                    let sel = Sel::Host(h.host.clone());
                    row.set_selected(selected == Some(&sel));
                    for &col in cols {
                        row.col(|ui| match col {
                            Col::Host => {
                                let addrs: Vec<String> =
                                    h.addrs.iter().map(IpAddr::to_string).collect();
                                ui.add(egui::Label::new(&h.host).truncate())
                                    .on_hover_text(addrs.join("\n"));
                            }
                            Col::Address => {
                                let text = match h.addrs.as_slice() {
                                    [one] => one.to_string(),
                                    [first, rest @ ..] => format!("{first}  +{}", rest.len()),
                                    [] => String::new(),
                                };
                                let text = egui::RichText::new(text).monospace();
                                ui.add(
                                    egui::Label::new(if h.named { text } else { text.weak() })
                                        .truncate(),
                                );
                            }
                            Col::Class => class_label(ui, h.class),
                            Col::Procs => number(ui, count(h.pids.len() as u64), false),
                            Col::Conns => number(ui, count(h.conns.len() as u64), false),
                            _ => sum_cell(ui, col, &h.sums),
                        });
                    }
                    let resp = row.response();
                    if resp.clicked() || resp.secondary_clicked() {
                        actions.push(Action::Select(sel.clone()));
                    }
                    resp.context_menu(|ui| {
                        if let Some(t) = target_of(&sel, conns, procs, hosts, names)
                            && item_menu(ui, item_actions(&t, links, whois), actions)
                        {
                            ui.close();
                        }
                    });
                });
            });
        for col in header_clicks {
            self.click_sort(col);
        }
    }

    fn inspector(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let Some(sel) = &self.selected else { return };
        let names = self.resolve.then(|| self.resolver.names());
        let (conns, procs, hosts) = (&self.tracker.conns, &self.procs, &self.hosts);
        let Some(target) = target_of(sel, conns, procs, hosts, names) else {
            return;
        };
        let sig = self.sigs.get(&target.path);
        if sig.is_none() && !target.path.is_empty() {
            actions.push(Action::Sign(target.path.clone()));
        }
        let pane = Pane {
            conns,
            procs,
            names,
            sig: sig.and_then(Option::as_ref),
            whois: &self.whois,
            links: self.links(),
            target: &target,
            now: self.now(),
        };
        // Narrower in a narrow window, which leaves the table room for its traffic columns.
        let size = (ui.available_width() * 0.3).clamp(300.0, 420.0);
        egui::Panel::right("inspector")
            .resizable(true)
            .default_size(size)
            .show(ui, |ui| {
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| match sel {
                        Sel::Conn(key) => {
                            if let Some(c) = conns.iter().find(|c| c.key == *key) {
                                conn_pane(ui, c, &pane, actions);
                            }
                        }
                        Sel::Proc(pid) => proc_pane(ui, *pid, &pane, actions),
                        Sel::Host(host) => {
                            if let Some(h) = hosts.iter().find(|h| h.host == *host) {
                                host_pane(ui, h, &pane, actions);
                            }
                        }
                    });
            });
    }
}

// MARK: inspector panes

/// What every pane of the inspector reads from.
struct Pane<'a> {
    conns: &'a [Conn],
    procs: &'a HashMap<i32, ProcInfo>,
    names: Option<&'a Names>,
    sig: Option<&'a Signature>,
    whois: &'a HashMap<IpAddr, WhoisState>,
    links: Links,
    target: &'a Target,
    now: Instant,
}

fn conn_pane(ui: &mut egui::Ui, c: &Conn, pane: &Pane, actions: &mut Vec<Action>) {
    let name = proc_name(pane.procs, c.key.pid);
    let host = c.key.remote.addr.and_then(|a| host_name(a, pane.names));
    let title = match (host, c.key.remote.addr, c.key.local.port) {
        (Some(host), ..) => host.to_string(),
        (None, Some(addr), _) => addr.to_string(),
        (None, None, Some(port)) => format!("Port {}", port_text(port)),
        (None, None, None) => "Unbound socket".to_string(),
    };
    ui.add(egui::Label::new(egui::RichText::new(title).heading()).truncate());
    ui.horizontal_wrapped(|ui| {
        badge(ui, &proto_text(c), BLUE);
        let state = c.state_text();
        if !state.is_empty() {
            badge(ui, state, state_color(c));
        }
        let class = c.class();
        if class != Class::Unspecified {
            badge(ui, class.label(), class_color(class));
        }
    });
    ui.add_space(2.0);
    ui.label(table::sentence(c, name, host));
    ui.add_space(4.0);
    target_row(ui, pane, actions);
    ui.separator();

    let peak = c.history.iter().copied().fold(1024.0, f32::max);
    let width = ui.available_width();
    sparkline(ui, egui::vec2(width, 44.0), &c.history, peak, BLUE).on_hover_text(format!(
        "In plus out over the last {} samples, up to {}",
        c.history.len(),
        rate(peak as f64)
    ));
    egui::Grid::new("now")
        .num_columns(2)
        .spacing([16.0, 3.0])
        .show(ui, |ui| {
            let mut line = |label: &str, value: String| {
                ui.weak(label);
                ui.monospace(value);
                ui.end_row();
            };
            line("In", rate(c.rate_in as f64));
            line("Out", rate(c.rate_out as f64));
            line("Total in", size(c.total_in));
            line("Total out", size(c.total_out));
            let age = pane.now.saturating_duration_since(c.first_seen);
            line(
                "Seen for",
                if c.older {
                    format!("{}: it was open before Relay looked", age_text(age, true))
                } else {
                    age_text(age, false)
                },
            );
        });
    ui.add_space(6.0);

    if let Some(addr) = c.key.remote.addr {
        ui.strong("Remote");
        if let Some(host) = host {
            field(ui, "Host name", host);
        }
        field(ui, "Address", &addr.to_string());
        if let Some(port) = c.key.remote.port {
            field(ui, "Port", &port_text(port));
        }
        field(ui, "Network", addr::explain(addr));
        whois_part(ui, addr, pane, actions);
    }
    ui.strong("Local");
    match c.key.local.addr {
        Some(addr) => {
            field(ui, "Address", &addr.to_string());
            if c.listening() {
                field(ui, "Network", addr::explain(addr));
            }
        }
        None => field(ui, "Address", "Any address of this Mac"),
    }
    match c.key.local.port {
        Some(port) => field(ui, "Port", &port_text(port)),
        None => field(ui, "Port", "None yet"),
    }
    if !c.iface.is_empty() {
        field(ui, "Interface", &c.iface);
    }
    process_part(ui, c.key.pid, pane);
}

fn proc_pane(ui: &mut egui::Ui, pid: i32, pane: &Pane, actions: &mut Vec<Action>) {
    ui.add(egui::Label::new(egui::RichText::new(proc_name(pane.procs, pid)).heading()).truncate());
    let mine: Vec<&Conn> = pane.conns.iter().filter(|c| c.key.pid == pid).collect();
    let open = || mine.iter().filter(|c| c.closed.is_none());
    let connected: Vec<&&Conn> = open().filter(|c| !c.listening()).collect();
    let listening: Vec<&&Conn> = open().filter(|c| c.listening()).collect();
    let remotes: HashSet<IpAddr> = connected.iter().filter_map(|c| c.key.remote.addr).collect();
    let mut sums = (0.0f64, 0.0f64, 0u64, 0u64);
    for c in &mine {
        sums.0 += c.rate_in as f64;
        sums.1 += c.rate_out as f64;
        sums.2 += c.total_in;
        sums.3 += c.total_out;
    }
    ui.label(format!(
        "{} open {} to {} {}, {} listening {}{}.",
        connected.len(),
        plural(connected.len(), "connection"),
        remotes.len(),
        plural(remotes.len(), "address"),
        listening.len(),
        plural(listening.len(), "socket"),
        match mine.len() - connected.len() - listening.len() {
            0 => String::new(),
            n => format!(", {n} closed in the last 30 s"),
        }
    ));
    ui.add_space(4.0);
    target_row(ui, pane, actions);
    ui.separator();
    egui::Grid::new("sums")
        .num_columns(2)
        .spacing([16.0, 3.0])
        .show(ui, |ui| {
            let mut line = |label: &str, value: String| {
                ui.weak(label);
                ui.monospace(value);
                ui.end_row();
            };
            line("In", rate(sums.0));
            line("Out", rate(sums.1));
            line("Total in", size(sums.2));
            line("Total out", size(sums.3));
        });
    ui.add_space(6.0);
    if !listening.is_empty() {
        ui.strong("Listens on");
        conn_links(ui, listening.iter().map(|c| **c), pane, actions);
        ui.add_space(6.0);
    }
    if !connected.is_empty() {
        ui.strong("Connected to");
        let mut busiest = connected.clone();
        busiest.sort_by(|a, b| b.rate().total_cmp(&a.rate()));
        conn_links(ui, busiest.into_iter().copied(), pane, actions);
        ui.add_space(6.0);
    }
    process_part(ui, pid, pane);
}

fn host_pane(ui: &mut egui::Ui, h: &HostRow, pane: &Pane, actions: &mut Vec<Action>) {
    ui.add(egui::Label::new(egui::RichText::new(&h.host).heading()).truncate());
    ui.horizontal_wrapped(|ui| badge(ui, h.class.label(), class_color(h.class)));
    ui.label(format!(
        "{} {} from {} {}.",
        h.conns.len(),
        plural(h.conns.len(), "connection"),
        h.pids.len(),
        plural(h.pids.len(), "process"),
    ));
    ui.add_space(4.0);
    target_row(ui, pane, actions);
    ui.separator();
    egui::Grid::new("sums")
        .num_columns(2)
        .spacing([16.0, 3.0])
        .show(ui, |ui| {
            let mut line = |label: &str, value: String| {
                ui.weak(label);
                ui.monospace(value);
                ui.end_row();
            };
            line("In", rate(h.sums.rate_in as f64));
            line("Out", rate(h.sums.rate_out as f64));
            line("Total in", size(h.sums.total_in));
            line("Total out", size(h.sums.total_out));
        });
    ui.add_space(6.0);
    for &addr in &h.addrs {
        field(ui, "Address", &addr.to_string());
        field(ui, "Network", addr::explain(addr));
        whois_part(ui, addr, pane, actions);
    }
    ui.strong("Connections");
    conn_links(
        ui,
        h.conns.iter().filter_map(|&i| pane.conns.get(i)),
        pane,
        actions,
    );
}

/// One clickable line per connection; the inspector moves to the one clicked.
fn conn_links<'a>(
    ui: &mut egui::Ui,
    conns: impl Iterator<Item = &'a Conn>,
    pane: &Pane,
    actions: &mut Vec<Action>,
) {
    let mut left = 0;
    for (i, c) in conns.enumerate() {
        if i >= LISTED {
            left += 1;
            continue;
        }
        let end = if c.listening() {
            c.key.local.text()
        } else {
            let host = c.key.remote.addr.and_then(|a| host_name(a, pane.names));
            match (host, c.key.remote.port) {
                (Some(host), Some(port)) => format!("{host}:{port}"),
                _ => c.key.remote.text(),
            }
        };
        let text = format!(
            "{} {}  {}  {}",
            proc_name(pane.procs, c.key.pid),
            proto_text(c),
            end,
            quiet_rate(c.rate() as f64)
        );
        let label = egui::Button::new(egui::RichText::new(text).monospace().small())
            .frame(false)
            .truncate();
        if ui.add(label).clicked() {
            actions.push(Action::Select(Sel::Conn(c.key)));
        }
    }
    if left > 0 {
        ui.weak(format!("and {left} more"));
    }
}

/// Who the process of a connection is.
fn process_part(ui: &mut egui::Ui, pid: i32, pane: &Pane) {
    ui.strong("Process");
    let info = pane.procs.get(&pid);
    ui.horizontal_wrapped(|ui| {
        ui.label(proc_name(pane.procs, pid));
        ui.weak(format!("PID {pid}"));
        if let Some(sig) = pane.sig {
            let (text, color) = signer_badge(&sig.signer);
            badge(ui, &text, color);
        }
    });
    let Some(info) = info else { return };
    let what = identity::describe(&info.name, &info.path);
    if !what.is_empty() {
        ui.label(what);
    }
    ui.add_space(4.0);
    if info.path.is_empty() {
        ui.weak("It had exited before Relay could ask where it runs from.");
        return;
    }
    field(ui, "Path", &info.path);
    if let Some(app) = identity::bundle(&info.path) {
        field(ui, "App", &app.path);
    }
    match pane.sig {
        Some(sig) => {
            field(ui, "Signed by", &signer_text(sig));
            if !sig.identifier.is_empty() {
                field(ui, "Identifier", &sig.identifier);
            }
            if !sig.team.is_empty() {
                field(ui, "Team", &sig.team);
            }
        }
        None => {
            ui.weak("Reading the signature…");
        }
    }
}

/// The button that asks whois, and what it answered.
fn whois_part(ui: &mut egui::Ui, addr: IpAddr, pane: &Pane, actions: &mut Vec<Action>) {
    // Only the registries of public addresses know an owner.
    if addr::classify(addr) != Class::Public {
        return;
    }
    match pane.whois.get(&addr) {
        None => {
            if ui.button(WHOIS_LABEL).on_hover_text(WHOIS_TIP).clicked() {
                actions.push(Action::Whois(addr));
            }
        }
        Some(None) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak("Asking whois…");
            });
        }
        Some(Some(Ok(owner))) => {
            for (label, value) in owner {
                field(ui, label, value);
            }
            ui.weak("From whois.");
        }
        Some(Some(Err(error))) => {
            ui.weak(error);
        }
    }
    ui.add_space(6.0);
}

/// The actions that apply to the item as a wrapped row of buttons, in the order of its menu.
/// Whois has its button next to the address it asks about, where its answer appears.
fn target_row(ui: &mut egui::Ui, pane: &Pane, actions: &mut Vec<Action>) {
    ui.horizontal_wrapped(|ui| {
        for a in item_actions(pane.target, pane.links, pane.whois)
            .into_iter()
            .flatten()
            .filter(|a| a.id != "connection.whois")
        {
            let Some(action) = a.action else { continue };
            let mut button = ui.button(a.label);
            if a.id == "connection.redline" {
                button = button.on_hover_text("What this process is and what else it is doing");
            }
            if a.id == "connection.contain" {
                button =
                    button.on_hover_text("Contain shows what it was sent and asks before it acts");
            }
            if button.clicked() {
                actions.push(action);
            }
        }
    });
}

// MARK: cells and widgets

/// How a column of the table is sized: by its content, or by a share of the room.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Width {
    /// Numbers and short words: this wide, and never narrower than `min`.
    Fixed { width: f32, min: f32 },
    /// Names and addresses, truncated: this share of what the fixed columns leave.
    Share { share: f32, min: f32, max: f32 },
}

fn width_of(col: Col) -> Width {
    let fixed = |width, min| Width::Fixed { width, min };
    match col {
        Col::Process => Width::Share {
            share: 0.3,
            min: 90.0,
            max: 260.0,
        },
        Col::Local => Width::Share {
            share: 0.25,
            min: 70.0,
            max: 320.0,
        },
        Col::Address => Width::Share {
            share: 0.4,
            min: 100.0,
            max: 300.0,
        },
        // The widest column of each view, which takes whatever is left.
        Col::Remote => Width::Share {
            share: 1.0,
            min: 100.0,
            max: f32::INFINITY,
        },
        Col::Host => Width::Share {
            share: 1.0,
            min: 120.0,
            max: f32::INFINITY,
        },
        Col::Proto => fixed(54.0, 44.0),
        Col::State => fixed(72.0, 56.0),
        Col::Iface => fixed(58.0, 40.0),
        Col::In | Col::Out => fixed(66.0, 56.0),
        Col::TotalIn | Col::TotalOut => fixed(62.0, 56.0),
        Col::Age => fixed(52.0, 44.0),
        Col::Class => fixed(64.0, 52.0),
        Col::Procs => fixed(74.0, 60.0),
        Col::Conns => fixed(86.0, 70.0),
    }
}

fn min_width(col: Col) -> f32 {
    match width_of(col) {
        Width::Fixed { min, .. } | Width::Share { min, .. } => min,
    }
}

/// Left out, in this order, when the table is too narrow for every column: the inspector
/// still shows them for the selected row.
const DROPPED_FIRST: [Col; 5] = [Col::Iface, Col::Proto, Col::Local, Col::Class, Col::Procs];

/// The columns of `cols` that fit in `width` points, each with its starting width; `wide`
/// takes what the others leave. `margin` is what the table adds around each column.
fn fit_columns(cols: &[Col], wide: Col, width: f32, margin: f32) -> Vec<(Col, f32)> {
    let mut shown = cols.to_vec();
    let fixed = |shown: &[Col]| -> f32 {
        shown
            .iter()
            .map(|&c| match width_of(c) {
                Width::Fixed { width, .. } => width,
                Width::Share { .. } => 0.0,
            })
            .sum()
    };
    let room = |shown: &[Col]| width - margin * shown.len() as f32;
    let shares = |shown: &[Col]| -> f32 {
        shown
            .iter()
            .filter(|c| matches!(width_of(**c), Width::Share { .. }))
            .map(|&c| min_width(c))
            .sum()
    };
    while fixed(&shown) + shares(&shown) > room(&shown) {
        let Some(drop) = DROPPED_FIRST
            .iter()
            .find(|c| **c != wide && shown.contains(c))
        else {
            break;
        };
        shown.retain(|c| c != drop);
    }
    let left = room(&shown) - fixed(&shown);
    let mut taken = 0.0;
    let mut widths: Vec<(Col, f32)> = shown
        .iter()
        .map(|&col| {
            let w = match width_of(col) {
                Width::Fixed { width, .. } => width,
                Width::Share { .. } if col == wide => 0.0,
                Width::Share { share, min, max } => (left * share).clamp(min, max),
            };
            if col != wide && matches!(width_of(col), Width::Share { .. }) {
                taken += w;
            }
            (col, w)
        })
        .collect();
    for (col, w) in &mut widths {
        if *col == wide {
            *w = (left - taken).max(min_width(wide));
        }
    }
    widths
}

/// The table of a view with the columns that fit its room. The widths start over whenever
/// that room changes (the window, the inspector) so that the traffic columns stay in sight;
/// `fitted` is the view and room they were last fitted to.
fn fitted_table<'u>(
    fitted: &mut Option<(Mode, i32)>,
    ui: &'u mut egui::Ui,
    mode: Mode,
    wide: Col,
) -> (TableBuilder<'u>, Vec<Col>) {
    // Text that can be selected takes the click: a click or right-click on a name or an
    // address would not reach its row.
    ui.style_mut().interaction.selectable_labels = false;
    let width = ui.available_rect_before_wrap().width() - ui.spacing().scroll.allocated_width();
    let margin = ui.visuals().table.cell_margin.sum().x;
    let fit = fit_columns(table::columns(mode), wide, width, margin);
    let mut builder = TableBuilder::new(ui)
        .id_salt(match mode {
            Mode::Connections => "conns",
            Mode::Listening => "listening",
            Mode::Hosts => "hosts",
        })
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .min_scrolled_height(0.0);
    let key = (mode, width.round() as i32);
    if *fitted != Some(key) {
        builder.reset();
        *fitted = Some(key);
    }
    for &(col, w) in &fit {
        builder = builder.column(column(col, w, col == wide));
    }
    (builder, fit.into_iter().map(|(col, _)| col).collect())
}

fn column(col: Col, width: f32, wide: bool) -> Column {
    let min = min_width(col);
    if wide {
        // Not resizable: it follows the window and the others.
        return Column::remainder()
            .at_least(min)
            .clip(true)
            .resizable(false);
    }
    match width_of(col) {
        Width::Share { .. } => Column::initial(width).at_least(min).clip(true),
        // Never clipped: a number cut short reads as another number.
        Width::Fixed { .. } => Column::initial(width).at_least(min),
    }
}

fn header_button(ui: &mut egui::Ui, col: Col, sort: Sort) -> egui::Response {
    let text = if sort.col == Some(col) {
        format!("{} {}", col.label(), if sort.desc { "▼" } else { "▲" })
    } else {
        col.label().to_string()
    };
    let r = ui.add(egui::Button::new(egui::RichText::new(text).strong()).frame(false));
    if col.tip().is_empty() {
        r
    } else {
        r.on_hover_text(col.tip())
    }
}

/// What a cell of a connection row is drawn from.
struct Cell<'a> {
    c: &'a Conn,
    name: &'a str,
    /// Of the executable; empty when unknown.
    path: &'a str,
    host: Option<&'a str>,
    nested: bool,
    now: Instant,
}

fn conn_cell(ui: &mut egui::Ui, col: Col, cell: &Cell) {
    let c = cell.c;
    let closed = c.closed.is_some();
    if closed {
        // Greyed out, whatever the cell would have coloured.
        let grey = ui.visuals().weak_text_color();
        ui.visuals_mut().override_text_color = Some(grey);
    }
    match col {
        Col::Process => {
            let text = egui::RichText::new(cell.name);
            if cell.nested {
                // Under its process: the name and pid are on the row above.
                ui.add_space(22.0);
                name_and_pid(ui, text.weak(), None, cell.path);
            } else {
                name_and_pid(ui, text, Some(c.key.pid), cell.path);
            }
        }
        Col::Proto => {
            ui.label(proto_text(c));
        }
        Col::Local => {
            ui.add(
                egui::Label::new(egui::RichText::new(c.key.local.text()).monospace()).truncate(),
            );
        }
        Col::Remote => {
            let Some(addr) = c.key.remote.addr else {
                return;
            };
            let style = ui.style().clone();
            let mut job = egui::text::LayoutJob::default();
            let shown = match cell.host {
                Some(host) => egui::RichText::new(host),
                None => egui::RichText::new(addr.to_string()).monospace(),
            };
            shown.append_to(
                &mut job,
                &style,
                egui::FontSelection::Default,
                egui::Align::Center,
            );
            if let Some(port) = c.key.remote.port {
                let port = match addr::port_name(port) {
                    Some(name) => format!("  :{port} {name}"),
                    None => format!("  :{port}"),
                };
                egui::RichText::new(port).weak().append_to(
                    &mut job,
                    &style,
                    egui::FontSelection::Default,
                    egui::Align::Center,
                );
            }
            let full = match cell.host {
                Some(host) => format!("{host}\n{}", c.key.remote.text()),
                None => c.key.remote.text(),
            };
            // The full name and address on hover, however narrow the column.
            ui.add(
                egui::Label::new(job)
                    .truncate()
                    .show_tooltip_when_elided(false),
            )
            .on_hover_text(format!("{full}\n{}", addr::explain(addr)));
        }
        Col::State => {
            let text = egui::RichText::new(c.state_text());
            ui.add(
                egui::Label::new(if closed {
                    text
                } else {
                    text.color(state_color(c))
                })
                .truncate(),
            );
        }
        Col::Iface => {
            ui.add(egui::Label::new(egui::RichText::new(&c.iface).weak()).truncate());
        }
        Col::In => number(ui, quiet_rate(c.rate_in as f64), false),
        Col::Out => number(ui, quiet_rate(c.rate_out as f64), false),
        Col::TotalIn => number(ui, quiet_size(c.total_in), false),
        Col::TotalOut => number(ui, quiet_size(c.total_out), false),
        Col::Age => number(
            ui,
            age_text(cell.now.saturating_duration_since(c.first_seen), c.older),
            true,
        ),
        Col::Host | Col::Address | Col::Class | Col::Procs | Col::Conns => {}
    }
}

/// A process name, truncated to its column with the pid after it; the name in full and the
/// executable's path on hover.
fn name_and_pid(ui: &mut egui::Ui, name: egui::RichText, pid: Option<i32>, path: &str) {
    let full = name.text().to_string();
    let style = ui.style().clone();
    let mut job = egui::text::LayoutJob::default();
    name.append_to(
        &mut job,
        &style,
        egui::FontSelection::Default,
        egui::Align::Center,
    );
    if let Some(pid) = pid {
        egui::RichText::new(format!("  {pid}")).weak().append_to(
            &mut job,
            &style,
            egui::FontSelection::Default,
            egui::Align::Center,
        );
    }
    let label = ui.add(
        egui::Label::new(job)
            .truncate()
            .show_tooltip_when_elided(false),
    );
    if label.hovered() {
        let tip = if path.is_empty() {
            full
        } else {
            format!("{full}\n{path}")
        };
        label.on_hover_text(tip);
    }
}

/// A cell of a row that adds connections up: a process or a host.
fn sum_cell(ui: &mut egui::Ui, col: Col, sums: &Sums) {
    match col {
        Col::In => number(ui, quiet_rate(sums.rate_in as f64), false),
        Col::Out => number(ui, quiet_rate(sums.rate_out as f64), false),
        Col::TotalIn => number(ui, quiet_size(sums.total_in), false),
        Col::TotalOut => number(ui, quiet_size(sums.total_out), false),
        _ => {}
    }
}

fn number(ui: &mut egui::Ui, text: String, weak: bool) {
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        let text = egui::RichText::new(text).monospace();
        ui.label(if weak { text.weak() } else { text });
    });
}

fn class_label(ui: &mut egui::Ui, class: Class) {
    ui.label(egui::RichText::new(class.label()).color(class_color(class)));
}

fn class_color(class: Class) -> egui::Color32 {
    match class {
        Class::Public => BLUE,
        Class::Private | Class::Multicast => GREEN,
        Class::Loopback | Class::Unspecified => ORANGE,
    }
}

fn state_color(c: &Conn) -> egui::Color32 {
    match c.state_text() {
        "Established" | "Open" => GREEN,
        "Listening" | "Bound" => BLUE,
        "Closed" => RED,
        _ => ORANGE,
    }
}

/// The newest value at the right edge; the line grows in from there.
fn sparkline(
    ui: &mut egui::Ui,
    size: egui::Vec2,
    values: &VecDeque<f32>,
    max: f32,
    color: egui::Color32,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        egui::CornerRadius::same(3),
        ui.visuals().faint_bg_color.gamma_multiply(1.5),
    );
    if values.len() >= 2 && max > 0.0 {
        let step = rect.width() / (HISTORY - 1) as f32;
        let left = rect.right() - step * (values.len() - 1) as f32;
        let points: Vec<egui::Pos2> = values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                egui::pos2(
                    left + step * i as f32,
                    rect.bottom() - 1.0 - (v / max).clamp(0.0, 1.0) * (rect.height() - 2.0),
                )
            })
            .collect();
        painter.add(egui::Shape::line(points, egui::Stroke::new(1.5, color)));
    }
    resp
}

fn badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.2))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).small().color(color));
        });
}

/// A weak label with its value underneath, wrapped: paths and host names get long.
fn field(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.weak(label);
    ui.add(egui::Label::new(egui::RichText::new(value).monospace()).wrap());
    ui.add_space(4.0);
}

fn signer_badge(signer: &Signer) -> (String, egui::Color32) {
    match signer {
        Signer::Apple => ("Apple".to_string(), GREEN),
        Signer::AppStore => ("App Store".to_string(), GREEN),
        Signer::Developer(name) => (name.clone(), BLUE),
        Signer::AdHoc => ("ad hoc signature".to_string(), ORANGE),
        Signer::Unsigned => ("unsigned".to_string(), RED),
        Signer::Unknown => ("signature unknown".to_string(), ORANGE),
    }
}

fn signer_text(sig: &Signature) -> String {
    let who = match &sig.signer {
        Signer::Apple => "Apple: part of macOS or an Apple app".to_string(),
        Signer::AppStore => "Apple, for the Mac App Store".to_string(),
        Signer::Developer(name) => format!("{name}, a developer identified by Apple"),
        Signer::AdHoc => {
            "Nobody in particular (ad hoc): built on this Mac or by a tool such as Homebrew"
                .to_string()
        }
        Signer::Unsigned => "Not signed".to_string(),
        Signer::Unknown => "Could not be read".to_string(),
    };
    if sig.hardened {
        format!("{who}; hardened runtime")
    } else {
        who
    }
}

// MARK: helpers

fn push(history: &mut VecDeque<f32>, value: f32) {
    if history.len() == HISTORY {
        history.pop_front();
    }
    history.push_back(value);
}

fn spawn_quiet(cmd: &mut Command) {
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn find_redline() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    [
        Some(PathBuf::from("/Applications/Redline.app")),
        home.map(|h| h.join("Applications/Redline.app")),
    ]
    .into_iter()
    .flatten()
    .find(|p| p.is_dir())
}

fn plural(n: usize, word: &str) -> String {
    match (n, word) {
        (1, _) => word.to_string(),
        (_, "address") | (_, "process") => format!("{word}es"),
        _ => format!("{word}s"),
    }
}

/// "812 MB", "1.4 GB": decimal units, for bytes on the wire.
fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e12 {
        format!("{:.2} TB", b / 1e12)
    } else if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.0} KB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

/// A total for the table: nothing at all for nothing.
fn quiet_size(bytes: u64) -> String {
    if bytes == 0 {
        String::new()
    } else {
        size(bytes)
    }
}

/// "1.2 MB/s"
fn rate(bytes_per_sec: f64) -> String {
    format!("{}/s", size(bytes_per_sec.max(0.0) as u64))
}

/// A rate for the table: nothing at all for a trickle, so that real traffic stands out.
fn quiet_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec < 1.0 {
        String::new()
    } else {
        rate(bytes_per_sec)
    }
}

/// "12,345"
fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Relay as a module of the Patina window: this process measures and draws, Patina shows what
/// it drew. Returns when Patina says Quit or goes away.
pub fn serve_module() -> std::io::Result<()> {
    crate::module::serve("Relay", VERSION, App::embedded)
}

impl crate::module::Module for App {
    fn logic(&mut self, ctx: &egui::Context, active: bool) {
        App::logic(self, ctx, active);
    }

    fn ui(&mut self, ui: &mut egui::Ui) {
        App::ui(self, ui);
    }

    fn menus(&self) -> Vec<Menu> {
        App::menus(self)
    }

    fn menu_action(&mut self, ctx: &egui::Context, id: &str) {
        App::menu_action(self, ctx, id);
    }

    fn take_links(&mut self) -> Vec<crate::module::Link> {
        App::take_links(self).into_iter().map(wire_link).collect()
    }

    fn open(&mut self, request: crate::module::Request) {
        use crate::module::Request;
        match request {
            Request::Pid(pid) => self.show_pid(pid),
            Request::Search(text) => self.show_search(&text),
            // Relay knows processes and addresses, not folders.
            Request::Folder(_) => {}
        }
    }
}

fn wire_link(link: Link) -> crate::module::Link {
    match link {
        Link::Process(pid) => crate::module::Link::Process(pid),
        Link::ContainProcess(pid) => crate::module::Link::ContainProcess(pid),
        Link::ContainAddress(addr) => crate::module::Link::ContainAddress(addr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::tests::{flow, rated, sample};
    use crate::nettop::Sample;

    /// An app that measures nothing and looks nothing up, with the channel to feed it.
    fn app() -> (App, Sender<Msg>) {
        let (tx, rx) = mpsc::channel();
        let mut app = App::new(Ctl::idle(), rx, Resolver::idle());
        app.redline = None;
        (app, tx)
    }

    fn two_processes() -> (Sample, HashMap<i32, ProcInfo>) {
        let p = |name: &str, path: &str| ProcInfo {
            name: name.to_string(),
            path: path.to_string(),
            apple: identity::apple_path(path),
        };
        (
            sample(vec![
                rated(
                    flow(
                        10,
                        "tcp4 192.0.2.10:50000<->198.51.100.7:443",
                        "Established",
                        900,
                        100,
                    ),
                    30.0,
                    10.0,
                ),
                flow(
                    10,
                    "tcp6 2001:db8::10.50001<->2001:db8:1::5.443",
                    "Established",
                    5,
                    5,
                ),
                flow(
                    10,
                    "tcp4 127.0.0.1:50002<->127.0.0.1:3000",
                    "Established",
                    5,
                    5,
                ),
                flow(20, "tcp4 *:3000<->*:*", "Listen", 0, 0),
                flow(
                    20,
                    "tcp4 192.0.2.10:50003<->198.51.100.9:22",
                    "Established",
                    0,
                    0,
                ),
            ]),
            HashMap::from([
                (
                    10,
                    p(
                        "Browser",
                        "/Applications/Browser.app/Contents/MacOS/Browser",
                    ),
                ),
                (20, p("sshd", "/usr/sbin/sshd")),
            ]),
        )
    }

    fn fed() -> (App, Sender<Msg>, egui::Context) {
        let (mut app, tx) = app();
        let (sample, procs) = two_processes();
        tx.send(Msg::Sample(sample, procs)).unwrap();
        let ctx = egui::Context::default();
        app.logic(&ctx, true);
        (app, tx, ctx)
    }

    fn ticked(menus: &[Menu], id: &str) -> bool {
        menus.iter().flat_map(|m| &m.items).any(
            |i| matches!(i, MenuItem::Action { id: have, checked: Some(true), .. } if have == id),
        )
    }

    fn enabled(menus: &[Menu], id: &str) -> bool {
        menus
            .iter()
            .flat_map(|m| &m.items)
            .any(|i| matches!(i, MenuItem::Action { id: have, enabled: true, .. } if have == id))
    }

    #[test]
    fn every_menu_item_has_its_own_id_and_is_acted_on() {
        let (mut app, _tx, ctx) = fed();
        let menus = app.menus();
        let ids: Vec<String> = menu::ids(&menus).iter().map(|s| s.to_string()).collect();
        let unique: HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());
        assert!(
            ids.iter()
                .all(|id| { id.contains('.') && *id == id.to_lowercase() && !id.contains(' ') })
        );
        assert!(!ids.contains(&"view.everything".to_string()));

        // Every item changes something the menus or the app show, or is one of the
        // actions, which are checked below.
        for id in &ids {
            let before = (app.menus(), app.focus_search);
            app.menu_action(&ctx, id);
            let acted = (app.menus(), app.focus_search) != before;
            assert!(
                // Connections is the view it starts in.
                acted || id.starts_with("connection.") || id == "view.connections",
                "{id} did nothing"
            );
        }
        assert_eq!(app.mode, Mode::Hosts);
        app.menu_action(&ctx, "view.connections");
        assert_eq!(app.mode, Mode::Connections);
        app.menu_action(&ctx, "view.interval.7");
        app.menu_action(&ctx, "no.such.item");
        assert_eq!(app.interval, 5);

        app.show_pid(10);
        assert!(menu::ids(&app.menus()).contains(&"view.everything"));
        app.menu_action(&ctx, "view.everything");
        assert_eq!(app.pid, None);
    }

    #[test]
    fn the_view_menu_ticks_what_is_on() {
        let (mut app, _tx, ctx) = fed();
        let m = app.menus();
        assert!(ticked(&m, "view.connections") && !ticked(&m, "view.listening"));
        assert!(ticked(&m, "view.grouped") && ticked(&m, "view.resolve"));
        assert!(!ticked(&m, "view.show.loopback") && !ticked(&m, "view.show.idle"));
        assert!(ticked(&m, "view.show.lan") && ticked(&m, "view.show.apple"));
        assert!(ticked(&m, "view.show.closed") && app.interval == 2);
        assert!(enabled(&m, "view.show_all") && !enabled(&m, "view.reset_filters"));

        app.menu_action(&ctx, "view.show_all");
        assert_eq!(app.filters, Filters::ALL);
        assert!(!enabled(&app.menus(), "view.show_all"));
        app.menu_action(&ctx, "view.show.apple");
        assert!(!app.filters.apple);
        app.menu_action(&ctx, "view.reset_filters");
        assert_eq!(app.filters, Filters::default());
        app.menu_action(&ctx, "view.hosts");
        assert!(app.mode == Mode::Hosts && ticked(&app.menus(), "view.hosts"));
    }

    #[test]
    fn the_connection_menu_follows_the_selection() {
        let (mut app, _tx, ctx) = fed();
        let actions = [
            "connection.copy_address",
            "connection.copy_host",
            "connection.copy_host_port",
            "connection.redline",
            "connection.reveal",
        ];
        // Nothing selected: nothing to act on, and acting anyway does nothing.
        assert!(actions.iter().all(|id| !enabled(&app.menus(), id)));
        for id in actions {
            app.menu_action(&ctx, id);
        }
        assert!(app.take_links().is_empty());

        let key = app.tracker.conns[0].key;
        app.selected = Some(Sel::Conn(key));
        let m = app.menus();
        assert!(enabled(&m, "connection.copy_address"));
        assert!(enabled(&m, "connection.copy_host_port") && enabled(&m, "connection.reveal"));
        // No name is known for it, and there is no Redline to open.
        assert!(!enabled(&m, "connection.copy_host") && !enabled(&m, "connection.redline"));
        assert_eq!(
            app.target().unwrap().host_port().unwrap(),
            "198.51.100.7:443"
        );

        app.resolver
            .learn("198.51.100.7".parse().unwrap(), Some("web.example.com"));
        assert!(enabled(&app.menus(), "connection.copy_host"));
        assert_eq!(
            app.target().unwrap().host_port().unwrap(),
            "web.example.com:443"
        );
        // With names off it is an address again.
        app.menu_action(&ctx, "view.resolve");
        assert!(!enabled(&app.menus(), "connection.copy_host"));
        assert_eq!(
            app.target().unwrap().host_port().unwrap(),
            "198.51.100.7:443"
        );

        app.selected = Some(Sel::Conn(app.tracker.conns[1].key));
        assert_eq!(
            app.target().unwrap().host_port().unwrap(),
            "[2001:db8:1::5]:443"
        );
        // A process row has no address; a wildcard listener no host to copy.
        app.selected = Some(Sel::Proc(20));
        let m = app.menus();
        assert!(!enabled(&m, "connection.copy_address") && enabled(&m, "connection.reveal"));
        app.selected = Some(Sel::Conn(app.tracker.conns[3].key));
        let t = app.target().unwrap();
        assert_eq!((t.addr, t.port, t.host_port()), (None, Some(3000), None));
    }

    #[test]
    fn the_right_click_menu_and_the_connection_menu_offer_the_same_actions() {
        let (mut app, _tx, ctx) = fed();
        app.embedded = true;
        // What the menu bar shows and what a right-click on the row draws, as (id, enabled),
        // None for a separator.
        let shape = |app: &App, sel: &Sel| {
            let bar: Vec<Option<(String, bool)>> = app.menus()[1]
                .items
                .iter()
                .map(|item| match item {
                    MenuItem::Action { id, enabled, .. } => Some((id.clone(), *enabled)),
                    _ => None,
                })
                .collect();
            let t =
                target_of(sel, &app.tracker.conns, &app.procs, &app.hosts, app.names()).unwrap();
            let row: Vec<Option<(String, bool)>> = item_actions(&t, app.links(), &app.whois)
                .into_iter()
                .map(|e| e.map(|a| (a.id.to_string(), a.action.is_some())))
                .collect();
            (bar, row)
        };

        let conn = Sel::Conn(app.tracker.conns[0].key);
        app.selected = Some(conn.clone());
        let (bar, row) = shape(&app, &conn);
        assert_eq!(bar, row);
        let enabled_ids: Vec<&str> = row
            .iter()
            .flatten()
            .filter(|e| e.1)
            .map(|e| &*e.0)
            .collect();
        assert_eq!(
            enabled_ids,
            [
                "connection.copy_address",
                "connection.copy_host_port",
                "connection.whois",
                "connection.redline",
                "connection.reveal",
                "connection.contain"
            ]
        );
        // Once whois was asked (never run here), its answer is in the inspector.
        app.whois.insert("198.51.100.7".parse().unwrap(), None);
        let (bar, row) = shape(&app, &conn);
        assert_eq!(bar, row);
        assert!(!enabled(&app.menus(), "connection.whois"));

        // A process row and a host row: the same list, other actions enabled.
        let proc_row = Sel::Proc(10);
        app.selected = Some(proc_row.clone());
        let (bar, row) = shape(&app, &proc_row);
        assert_eq!(bar, row);
        assert!(!enabled(&app.menus(), "connection.copy_address"));
        app.menu_action(&ctx, "view.hosts");
        app.logic(&ctx, true);
        let host = app.row_sel(0).unwrap();
        app.selected = Some(host.clone());
        let (bar, row) = shape(&app, &host);
        assert_eq!(bar, row);
        assert!(!enabled(&app.menus(), "connection.reveal"));
    }

    #[test]
    fn inspect_in_redline_is_a_link_when_embedded() {
        let (mut app, _tx, ctx) = fed();
        app.selected = Some(Sel::Conn(app.tracker.conns[0].key));
        app.embedded = true;
        assert!(enabled(&app.menus(), "connection.redline"));
        app.menu_action(&ctx, "connection.redline");
        assert_eq!(app.take_links(), [Link::Process(10)]);
        assert!(app.take_links().is_empty());
    }

    #[test]
    fn contain_is_offered_only_where_the_links_arrive() {
        let (mut app, _tx, ctx) = fed();
        app.selected = Some(Sel::Conn(app.tracker.conns[0].key));
        let has = |app: &App| menu::ids(&app.menus()).contains(&"connection.contain");
        // On its own there is nothing to launch Contain with.
        assert!(!has(&app));
        app.menu_action(&ctx, "connection.contain");
        assert!(app.take_links().is_empty());
        // Compiled into Patina: not served, so every link is read.
        app.embedded = true;
        assert!(has(&app) && enabled(&app.menus(), "connection.contain"));
        // Served by a Patina of revision 1, which would drop the links; revision 2 reads them.
        let served = |app: &App, r: u32| {
            app.ctx
                .data_mut(|d| d.insert_temp(egui::Id::unique("patina.module.revision"), r))
        };
        served(&app, 1);
        assert_eq!(crate::module::revision(&app.ctx), Some(1));
        assert!(!has(&app));
        served(&app, 2);
        assert!(has(&app));
    }

    #[test]
    fn contain_sends_the_process_and_the_address_at_the_other_end() {
        use crate::module::{Link as Wire, Module};
        let (mut app, tx) = app();
        app.embedded = true;
        let flows = vec![
            flow(
                30,
                "tcp4 198.51.100.20:50010<->192.0.2.10:443",
                "Established",
                0,
                0,
            ),
            flow(30, "tcp4 *:8080<->*:*", "Listen", 0, 0),
            flow(
                30,
                "tcp4 127.0.0.1:50011<->127.0.0.1:8080",
                "Established",
                0,
                0,
            ),
            flow(
                30,
                "tcp6 2001:db8::20.50012<->2001:db8::30.443",
                "Established",
                0,
                0,
            ),
        ];
        tx.send(Msg::Sample(sample(flows), HashMap::new())).unwrap();
        let ctx = egui::Context::default();
        app.logic(&ctx, true);
        let mut contain = |pick: &dyn Fn(&Conn) -> bool| {
            let c = app.tracker.conns.iter().find(|c| pick(c));
            app.selected = Some(Sel::Conn(c.expect("the connection").key));
            app.menu_action(&ctx, "connection.contain");
            app.take_links()
        };
        let peer: IpAddr = "192.0.2.10".parse().unwrap();
        assert_eq!(
            contain(&|c| c.key.remote.addr == Some(peer)),
            [
                Link::ContainProcess(30),
                Link::ContainAddress("192.0.2.10".to_string())
            ]
        );
        // A listening socket has nobody at the other end, and loopback is this Mac.
        assert_eq!(contain(&|c| c.listening()), [Link::ContainProcess(30)]);
        assert_eq!(
            contain(&|c| c.key.local.port == Some(50011)),
            [Link::ContainProcess(30)]
        );
        // A process row has only the process.
        app.selected = Some(Sel::Proc(30));
        app.menu_action(&ctx, "connection.contain");
        assert_eq!(app.take_links(), [Link::ContainProcess(30)]);
        // As a module both go out as the protocol's links.
        let v6 = app
            .tracker
            .conns
            .iter()
            .find(|c| c.key.v6)
            .map(|c| c.key)
            .unwrap();
        app.selected = Some(Sel::Conn(v6));
        app.menu_action(&ctx, "connection.contain");
        assert_eq!(
            Module::take_links(&mut app),
            [
                Wire::ContainProcess(30),
                Wire::ContainAddress("2001:db8::30".to_string())
            ]
        );
    }

    #[test]
    fn as_a_module_inspect_in_redline_goes_out_as_a_process_link() {
        use crate::module::{Link as Wire, Module};
        let (mut app, _tx, ctx) = fed();
        app.selected = Some(Sel::Conn(app.tracker.conns[0].key));
        app.embedded = true;
        app.menu_action(&ctx, "connection.redline");
        assert_eq!(Module::take_links(&mut app), [Wire::Process(10)]);
        assert!(Module::take_links(&mut app).is_empty());
    }

    #[test]
    fn a_module_request_shows_a_pid_or_a_search_and_ignores_a_folder() {
        use crate::module::{Module, Request};
        let (mut app, _tx, ctx) = fed();
        app.menu_action(&ctx, "view.show_all");
        app.open(Request::Pid(20));
        app.logic(&ctx, true);
        // sshd and its one connection.
        assert_eq!((app.pid, app.rows.len()), (Some(20), 2));
        app.open(Request::Search("198.51.100.7".to_string()));
        assert_eq!(app.query, "198.51.100.7");
        app.open(Request::Folder(PathBuf::from("/tmp")));
        assert_eq!((app.pid, app.query.as_str()), (Some(20), "198.51.100.7"));
    }

    #[test]
    fn rows_follow_the_view_the_filters_and_the_pid() {
        let (mut app, _tx, ctx) = fed();
        // Browser with its two public connections, sshd's idle one hidden.
        assert_eq!(app.rows.len(), 3);
        assert!(matches!(
            app.rows[0],
            Row::Proc {
                pid: 10,
                conns: 2,
                open: true,
                ..
            }
        ));
        app.menu_action(&ctx, "view.show_all");
        app.logic(&ctx, true);
        assert_eq!(app.rows.len(), 2 + 4);
        app.apply(Action::Toggle(10), &ctx);
        app.logic(&ctx, true);
        assert_eq!(app.rows.len(), 2 + 1);
        app.menu_action(&ctx, "view.grouped");
        app.logic(&ctx, true);
        assert_eq!(app.rows.len(), 4);

        app.menu_action(&ctx, "view.listening");
        app.logic(&ctx, true);
        assert_eq!(app.rows.len(), 1);
        assert_eq!(app.row_sel(0), Some(Sel::Conn(app.tracker.conns[3].key)));

        app.menu_action(&ctx, "view.hosts");
        app.logic(&ctx, true);
        assert!(app.rows.is_empty());
        assert_eq!(app.hosts.len(), 4);
        app.show_search("198.51.100.9");
        app.logic(&ctx, true);
        assert_eq!(app.hosts.len(), 1);
        assert_eq!(app.row_sel(0), Some(Sel::Host("198.51.100.9".to_string())));

        app.show_search("");
        app.menu_action(&ctx, "view.connections");
        app.show_pid(20);
        app.logic(&ctx, true);
        assert_eq!(app.rows.len(), 1);
        app.show_pid(None);
        app.logic(&ctx, true);
        assert_eq!(app.rows.len(), 4);
    }

    #[test]
    fn a_pid_that_is_asked_for_is_unfolded() {
        let (mut app, _tx, ctx) = fed();
        app.apply(Action::Toggle(10), &ctx);
        assert!(app.folded.contains(&10));
        app.show_pid(10);
        assert!(app.folded.is_empty());
    }

    #[test]
    fn nothing_is_measured_while_paused_or_out_of_sight() {
        let (mut app, tx, ctx) = fed();
        let ctl = app.ctl.clone();
        assert!(!ctl.paused());
        app.logic(&ctx, false);
        assert!(ctl.paused());
        // A sample that was already on its way does not change what is shown.
        tx.send(Msg::Sample(sample(vec![]), HashMap::new()))
            .unwrap();
        app.logic(&ctx, false);
        assert!(app.tracker.conns.iter().all(|c| c.closed.is_none()));
        app.logic(&ctx, true);
        assert!(!ctl.paused());

        app.menu_action(&ctx, "view.paused");
        assert!(ctl.paused() && ticked(&app.menus(), "view.paused"));
        // The ages stand still as well.
        let frozen = app.now();
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(app.now(), frozen);
        app.logic(&ctx, false);
        app.logic(&ctx, true);
        // Still paused by the user.
        assert!(ctl.paused());
        app.menu_action(&ctx, "view.paused");
        assert!(!ctl.paused() && app.now() > frozen);
    }

    #[test]
    fn a_connection_that_is_gone_is_closed_and_the_arrows_walk_the_rows() {
        let (mut app, tx, ctx) = fed();
        app.move_selection(true);
        assert_eq!(app.selected, Some(Sel::Proc(10)));
        app.move_selection(true);
        let first = app.tracker.conns[0].key;
        assert_eq!(app.selected, Some(Sel::Conn(first)));
        app.move_selection(false);
        app.move_selection(false);
        assert_eq!(app.selected, Some(Sel::Proc(10)));

        app.selected = Some(Sel::Conn(first));
        tx.send(Msg::Sample(sample(vec![]), HashMap::new()))
            .unwrap();
        app.logic(&ctx, true);
        // Still listed, as closed, and its process is still known by name.
        assert!(app.tracker.conns.iter().all(|c| c.closed.is_some()));
        assert_eq!(proc_name(&app.procs, 10), "Browser");
        assert_eq!(app.selected, Some(Sel::Conn(first)));
        assert!(app.notice.is_none());
    }

    #[test]
    fn names_are_asked_for_only_while_they_are_switched_on() {
        let (mut app, tx) = app();
        app.resolve = false;
        let (s, procs) = two_processes();
        tx.send(Msg::Sample(s, procs)).unwrap();
        let ctx = egui::Context::default();
        app.logic(&ctx, true);
        assert_eq!(app.resolver.waiting(), 0);
        app.menu_action(&ctx, "view.resolve");
        // The three public addresses; never loopback or a wildcard.
        assert_eq!(app.resolver.waiting(), 3);
    }

    #[test]
    fn the_columns_fit_and_the_traffic_stays_in_sight() {
        let margin = 8.0;
        let check = |mode: Mode, wide: Col, width: f32| {
            let fit = fit_columns(table::columns(mode), wide, width, margin);
            let used: f32 = fit.iter().map(|(_, w)| w + margin).sum();
            for &(col, w) in &fit {
                assert!(w >= min_width(col), "{col:?} at {width}: {w}");
            }
            (fit.iter().map(|(c, _)| *c).collect::<Vec<Col>>(), used)
        };
        let traffic = [Col::In, Col::Out, Col::TotalIn, Col::TotalOut, Col::Age];

        // The window as it opens, without and with the inspector.
        for width in [1460.0, 1050.0] {
            let (shown, used) = check(Mode::Connections, Col::Remote, width);
            assert_eq!(shown, table::columns(Mode::Connections), "at {width}");
            assert!(used <= width + 0.5, "{used} > {width}");
        }
        // 1100 pt with the inspector.
        let (shown, used) = check(Mode::Connections, Col::Remote, 760.0);
        assert!(used <= 760.5, "{used}");
        assert!(!shown.contains(&Col::Iface));
        assert!(shown.contains(&Col::Remote) && shown.contains(&Col::Process));
        assert!(traffic.iter().all(|c| shown.contains(c)));

        // Too narrow for anything else: the remote end and the traffic are what is left.
        let (shown, _) = check(Mode::Connections, Col::Remote, 300.0);
        assert_eq!(
            shown,
            [
                Col::Process,
                Col::Remote,
                Col::State,
                Col::In,
                Col::Out,
                Col::TotalIn,
                Col::TotalOut,
                Col::Age
            ]
        );

        // Listening ports have no remote: the local end is the wide one and stays.
        let (shown, used) = check(Mode::Listening, Col::Local, 760.0);
        assert!(shown.contains(&Col::Local) && used <= 760.5);
        let (shown, used) = check(Mode::Hosts, Col::Host, 1050.0);
        assert_eq!(shown, table::columns(Mode::Hosts));
        assert!(used <= 1050.5, "{used}");
        let (shown, used) = check(Mode::Hosts, Col::Host, 760.0);
        assert!(!shown.contains(&Col::Class) && shown.contains(&Col::Host));
        assert!(used <= 760.5, "{used}");
    }

    #[test]
    fn formatting() {
        assert_eq!(size(999), "999 B");
        assert_eq!(size(1_500), "2 KB");
        assert_eq!(size(1_500_000), "1.5 MB");
        assert_eq!(size(2_340_000_000), "2.34 GB");
        assert_eq!(rate(1_200_000.0), "1.2 MB/s");
        assert_eq!(quiet_rate(0.4), "");
        assert_eq!(quiet_rate(12.0), "12 B/s");
        assert_eq!(quiet_size(0), "");
        assert_eq!(count(1_234_567), "1,234,567");
        assert_eq!(plural(1, "connection"), "connection");
        assert_eq!(plural(2, "address"), "addresses");
        assert_eq!(plural(0, "socket"), "sockets");
    }
}
