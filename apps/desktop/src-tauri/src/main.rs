// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if !grantgate_core::bridge::desktop_bridge() {
        grantgate_desktop_lib::run();
    }
}
