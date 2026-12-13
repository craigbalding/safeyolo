use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use x11rb::COPY_DEPTH_FROM_PARENT;
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Arc, AtomEnum, ChangeGCAux, ChangeWindowAttributesAux, ConfigureWindowAux, ConnectionExt,
    CreateGCAux, CreateWindowAux, EventMask, InputFocus, PropMode, Rectangle, StackMode,
    WindowClass,
};
use x11rb::wrapper::ConnectionExt as _;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const WIDTH: u16 = 192;
const BAR_HEIGHT: u16 = 42;
const ROW: u16 = 30;

pub fn run(launcher: &Path) -> io::Result<()> {
    display(launcher).map_err(|error| io::Error::other(error.to_string()))
}

fn display(launcher: &Path) -> Result<()> {
    let (connection, screen_number) = x11rb::connect(None)?;
    let screen = &connection.setup().roots[screen_number];
    let root = screen.root;
    let window = connection.generate_id()?;
    let popup = connection.generate_id()?;
    let corner = connection.generate_id()?;
    let gc = connection.generate_id()?;
    let color = |red, green, blue| -> Result<u32> {
        Ok(connection
            .alloc_color(screen.default_colormap, red, green, blue)?
            .reply()?
            .pixel)
    };
    let bar = color(0x1515, 0x2323, 0x2f2f)?;
    let gold = color(0xf3f3, 0xcaca, 0x5151)?;
    let ink = color(0xe6e6, 0xeded, 0xf3f3)?;
    let border = color(0x5454, 0x7171, 0x8484)?;
    let background = (0..32)
        .map(|band| {
            color(
                0x2c2c - band * 180,
                0x4b4b - band * 290,
                0x6060 - band * 300,
            )
        })
        .collect::<Result<Vec<_>>>()?;

    connection.change_window_attributes(
        root,
        &ChangeWindowAttributesAux::new()
            .event_mask(EventMask::STRUCTURE_NOTIFY | EventMask::PROPERTY_CHANGE),
    )?;
    connection
        .create_window(
            COPY_DEPTH_FROM_PARENT,
            window,
            root,
            0,
            0,
            WIDTH,
            BAR_HEIGHT,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &CreateWindowAux::new().background_pixel(bar).event_mask(
                EventMask::EXPOSURE | EventMask::BUTTON_PRESS | EventMask::LEAVE_WINDOW,
            ),
        )?
        .check()?;
    // The menu is transient and may cover a window without changing its layout.
    connection
        .create_window(
            COPY_DEPTH_FROM_PARENT,
            popup,
            root,
            0,
            BAR_HEIGHT as i16,
            WIDTH,
            ROW,
            1,
            WindowClass::INPUT_OUTPUT,
            0,
            &CreateWindowAux::new()
                .override_redirect(1)
                .background_pixel(bar)
                .border_pixel(border)
                .event_mask(
                    EventMask::EXPOSURE
                        | EventMask::BUTTON_PRESS
                        | EventMask::KEY_PRESS
                        | EventMask::FOCUS_CHANGE,
                ),
        )?
        .check()?;
    connection.create_gc(
        gc,
        window,
        &CreateGCAux::new().foreground(ink).background(bar),
    )?;
    let label_gc = connection.generate_id()?;
    connection.create_gc(
        label_gc,
        window,
        &CreateGCAux::new().foreground(ink).background(bar),
    )?;
    let font = connection.generate_id()?;
    if connection.open_font(font, b"10x20")?.check().is_ok() {
        connection.change_gc(label_gc, &ChangeGCAux::new().font(font))?;
        connection.close_font(font)?;
    }
    // A small input-only corner can reveal the launcher without covering pixels.
    connection
        .create_window(
            COPY_DEPTH_FROM_PARENT,
            corner,
            root,
            0,
            0,
            4,
            4,
            0,
            WindowClass::INPUT_ONLY,
            0,
            &CreateWindowAux::new()
                .override_redirect(1)
                .event_mask(EventMask::ENTER_WINDOW),
        )?
        .check()?;
    let atom = |name| -> Result<u32> { Ok(connection.intern_atom(false, name)?.reply()?.atom) };
    connection.change_property32(
        PropMode::REPLACE,
        window,
        atom(b"_NET_WM_WINDOW_TYPE")?,
        AtomEnum::ATOM,
        &[atom(b"_NET_WM_WINDOW_TYPE_DOCK")?],
    )?;
    connection.change_property8(
        PropMode::REPLACE,
        window,
        AtomEnum::WM_NAME,
        AtomEnum::STRING,
        b"Applications",
    )?;
    let paint_background = |width: u16, height: u16| -> Result<()> {
        let pixmap = connection.generate_id()?;
        connection.create_pixmap(screen.root_depth, pixmap, root, width, height)?;
        for (index, &pixel) in background.iter().enumerate() {
            let start = usize::from(height) * index / background.len();
            let end = usize::from(height) * (index + 1) / background.len();
            connection.change_gc(gc, &ChangeGCAux::new().foreground(pixel))?;
            connection.poly_fill_rectangle(
                pixmap,
                gc,
                &[Rectangle {
                    x: 0,
                    y: start as i16,
                    width,
                    height: (end - start) as u16,
                }],
            )?;
        }
        connection.change_window_attributes(
            root,
            &ChangeWindowAttributesAux::new().background_pixmap(pixmap),
        )?;
        connection.clear_area(false, root, 0, 0, 0, 0)?;
        connection.free_pixmap(pixmap)?;
        Ok(())
    };
    paint_background(screen.width_in_pixels, screen.height_in_pixels)?;
    connection.change_gc(gc, &ChangeGCAux::new().foreground(ink))?;
    connection.map_window(window)?.check()?;

    let active_window = atom(b"_NET_ACTIVE_WINDOW")?;
    let window_state = atom(b"_NET_WM_STATE")?;
    let maximized_vert = atom(b"_NET_WM_STATE_MAXIMIZED_VERT")?;
    let maximized_horz = atom(b"_NET_WM_STATE_MAXIMIZED_HORZ")?;
    let fullscreen = atom(b"_NET_WM_STATE_FULLSCREEN")?;
    let pointer_over_launcher = || -> Result<bool> {
        let pointer = connection.query_pointer(window)?.reply()?;
        Ok(pointer.same_screen
            && (0..WIDTH as i16).contains(&pointer.win_x)
            && (0..BAR_HEIGHT as i16).contains(&pointer.win_y))
    };
    let mut active = 0;
    let mut maximized = false;
    let mut refresh_active = true;
    let mut refresh_state = true;
    let mut revealed = false;
    let mut visible = true;
    let mut expanded = false;
    let mut apps: Vec<App> = Vec::new();
    let paint_label = |expanded: bool| -> Result<()> {
        connection.clear_area(false, window, 0, 0, 0, 0)?;
        let label = if expanded {
            b"Applications ^"
        } else {
            b"Applications v"
        };
        // SafeYolo's switch mark, drawn at the size used in the launcher.
        let circle = |x, y, diameter| Arc {
            x,
            y,
            width: diameter,
            height: diameter,
            angle1: 0,
            angle2: 360 * 64,
        };
        connection.change_gc(gc, &ChangeGCAux::new().foreground(gold))?;
        connection.poly_fill_arc(window, gc, &[circle(12, 15, 12), circle(22, 15, 12)])?;
        connection.poly_fill_rectangle(
            window,
            gc,
            &[Rectangle {
                x: 18,
                y: 15,
                width: 10,
                height: 12,
            }],
        )?;
        connection.change_gc(gc, &ChangeGCAux::new().foreground(bar))?;
        connection.poly_fill_arc(window, gc, &[circle(24, 17, 8)])?;
        connection.change_gc(gc, &ChangeGCAux::new().foreground(gold))?;
        connection.poly_fill_arc(window, gc, &[circle(26, 19, 4)])?;
        connection.change_gc(gc, &ChangeGCAux::new().foreground(ink))?;
        connection.image_text8(window, label_gc, 45, 27, label)?;
        Ok(())
    };
    let close_menu = || -> Result<()> {
        connection.unmap_window(popup)?;
        paint_label(false)
    };

    loop {
        if refresh_active {
            refresh_active = false;
            let focused = connection
                .get_property(false, root, active_window, AtomEnum::WINDOW, 0, 1)?
                .reply()?
                .value32()
                .and_then(|mut values| values.next())
                .unwrap_or(0);
            if focused != active
                && focused != popup
                && focused != window
                && !(expanded && focused == 0)
            {
                if active != 0 {
                    let _ = connection
                        .change_window_attributes(
                            active,
                            &ChangeWindowAttributesAux::new().event_mask(EventMask::NO_EVENT),
                        )?
                        .check();
                }
                active = focused;
                refresh_state = true;
                if active != 0 {
                    let _ = connection
                        .change_window_attributes(
                            active,
                            &ChangeWindowAttributesAux::new()
                                .event_mask(EventMask::PROPERTY_CHANGE),
                        )?
                        .check();
                }
            }
        }
        if refresh_state {
            refresh_state = false;
            let state = connection
                .get_property(false, active, window_state, AtomEnum::ATOM, 0, 64)?
                .reply()
                .ok();
            let states = state
                .as_ref()
                .and_then(|reply| reply.value32())
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            let was_maximized = maximized;
            maximized = states.contains(&fullscreen)
                || (states.contains(&maximized_vert) && states.contains(&maximized_horz));
            if maximized && !was_maximized && !expanded {
                revealed = false;
            }
        }
        let show = !maximized || revealed || expanded;
        if show != visible {
            if show {
                connection.unmap_window(corner)?;
                connection.map_window(window)?;
                connection.configure_window(
                    window,
                    &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE),
                )?;
            } else {
                connection.unmap_window(window)?;
                connection.map_window(corner)?;
                connection.configure_window(
                    corner,
                    &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE),
                )?;
            }
            visible = show;
        }
        connection.flush()?;
        match connection.wait_for_event()? {
            Event::PropertyNotify(event) if event.window == root && event.atom == active_window => {
                refresh_active = true
            }
            Event::PropertyNotify(event)
                if event.window == active && event.atom == window_state =>
            {
                refresh_state = true
            }
            Event::EnterNotify(event) if event.event == corner => revealed = true,
            Event::LeaveNotify(event) if event.event == window && !expanded => {
                if !pointer_over_launcher()? {
                    revealed = false;
                }
            }
            Event::Expose(event) if event.count == 0 && event.window == window => {
                paint_label(expanded)?;
            }
            Event::Expose(event) if event.count == 0 && event.window == popup => {
                if apps.is_empty() {
                    connection.image_text8(popup, gc, 12, 19, b"No apps installed")?;
                }
                for (index, app) in apps.iter().enumerate() {
                    connection.image_text8(
                        popup,
                        gc,
                        12,
                        19 + ROW as i16 * index as i16,
                        app.label,
                    )?;
                }
            }
            Event::ConfigureNotify(event) if event.window == root => {
                paint_background(event.width, event.height)?;
                connection.change_gc(gc, &ChangeGCAux::new().foreground(ink))?;
            }
            Event::ButtonPress(event) if event.detail == 1 && event.event == window => {
                expanded = !expanded;
                if expanded {
                    apps = available_apps(launcher);
                    let anchor = connection
                        .translate_coordinates(window, root, 0, BAR_HEIGHT as i16)?
                        .reply()?;
                    connection.configure_window(
                        popup,
                        &ConfigureWindowAux::new()
                            .x(i32::from(anchor.dst_x))
                            .y(i32::from(anchor.dst_y))
                            .height(u32::from(ROW) * apps.len().max(1) as u32)
                            .stack_mode(StackMode::ABOVE),
                    )?;
                    connection.map_window(popup)?;
                    connection.set_input_focus(InputFocus::PARENT, popup, event.time)?;
                    paint_label(true)?;
                } else {
                    close_menu()?;
                    revealed = pointer_over_launcher()?;
                }
            }
            Event::ButtonPress(event) if event.detail == 1 && event.event == popup => {
                let row = event.event_y.max(0) as usize / usize::from(ROW);
                if let Some(app) = apps.get(row) {
                    if let Err(error) = app.launch(launcher) {
                        eprintln!("could not launch guest application: {error}");
                    }
                }
                expanded = false;
                close_menu()?;
                revealed = pointer_over_launcher()?;
            }
            Event::FocusOut(_) | Event::KeyPress(_) if expanded => {
                expanded = false;
                close_menu()?;
                revealed = pointer_over_launcher()?;
            }
            _ => {}
        }
    }
}

struct App {
    label: &'static [u8],
    args: &'static [&'static str],
}

impl App {
    fn launch(&self, launcher: &Path) -> io::Result<()> {
        let mut child = Command::new(launcher)
            .args(self.args)
            .stdin(Stdio::null())
            .spawn()?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

fn available_apps(launcher: &Path) -> Vec<App> {
    let Ok(output) = Command::new(launcher).arg("applications").output() else {
        return Vec::new();
    };
    let mut apps = Vec::new();
    for line in output.stdout.split(|byte| *byte == b'\n') {
        match line {
            b"terminal" => apps.push(App {
                label: b"Terminal",
                args: &["terminal"],
            }),
            b"browser" => apps.push(App {
                label: b"Browser",
                args: &["browser", "about:blank"],
            }),
            _ => {}
        }
    }
    apps
}
