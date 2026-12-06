pub mod chat;
pub mod command_palette;
pub mod dialog;
pub mod file_picker;
pub mod input;
pub mod notification;
pub mod search;
pub mod sidebar;
pub mod status_bar;
pub mod theme;

use ratatui::{
    Frame,
    buffer::Buffer,
    layout::{Constraint, Direction, Layout},
};

use crate::state::{AppState, NavigationState};

/// Render the entire UI based on the current application state.
pub fn render(frame: &mut Frame, state: &AppState) {
    // Main layout: sidebar | content area, with 2-line status bar at the bottom
    let outer_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(2)])
        .split(frame.area());

    let main_area = outer_chunks[0];
    let status_area = outer_chunks[1];

    // Render status bar
    status_bar::render(frame, status_area, state);

    // Split main area into sidebar and content
    let content_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(main_area);

    let sidebar_area = content_chunks[0];
    let chat_area = content_chunks[1];

    // Always render the sidebar
    sidebar::render(frame, sidebar_area, state);

    // Render the main content area based on navigation state
    match state.navigation {
        NavigationState::Chat => {
            // Determine input height: base 3 + context lines
            let context_lines = state.reply_to.is_some() as u16
                + state.edit_message.is_some() as u16
                + (!state.pending_attachments.is_empty()) as u16;
            let input_height = 2 + context_lines;

            let chat_chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(3), Constraint::Length(input_height)])
                .split(chat_area);

            chat::render(frame, chat_chunks[0], state);
            input::render(frame, chat_chunks[1], state);

            // Render command palette overlay above input if active.
            if state.command_palette.active {
                command_palette::render(frame, chat_chunks[0], state);
            }
        }
        NavigationState::Search => {
            search::render(frame, chat_area, state);
        }
        NavigationState::Help => {
            dialog::render_help(frame, chat_area, state);
        }
        NavigationState::Settings => {
            dialog::render_settings(frame, chat_area, state);
        }
        NavigationState::ConversationList => {
            // Show a welcome / placeholder in the content area
            dialog::render_welcome(frame, chat_area, state);
        }
    }

    // Render file picker overlay (on top of content).
    if state.file_picker.is_some() {
        file_picker::render(frame, state);
    }

    // Render confirmation dialog overlay (on top of content, below notification).
    if state.confirm_dialog.is_some() {
        dialog::render_confirm(frame, state);
    }

    // Render notification toast last (on top of everything).
    notification::render(frame, frame.area(), state);

    // Last line of defence: ratatui removes only "\n" from the text it
    // renders, and the remote strings in the state are sanitized where they
    // enter it. Make sure no control character reaches the terminal, whatever
    // path the text took.
    remove_control_characters(frame.buffer_mut());
}

/// Remove control characters (ESC among them) from every cell of `buffer`.
fn remove_control_characters(buffer: &mut Buffer) {
    for cell in &mut buffer.content {
        if cell.symbol().contains(char::is_control) {
            let clean: String = cell.symbol().chars().filter(|c| !c.is_control()).collect();
            cell.set_symbol(if clean.is_empty() { " " } else { &clean });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use ratatui::{Terminal, backend::TestBackend};

    use super::*;
    use crate::state::app_state::{ActiveChat, ChatMessage, ConversationSummary};

    /// OSC 52: asks the terminal to put "pwned" on the clipboard.
    const OSC52: &str = "\x1b]52;c;cHduZWQ=\x07";

    fn render_to_string(state: &AppState) -> String {
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|frame| render(frame, state)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn hostile_state() -> AppState {
        let mut state = AppState::new();
        let message = ChatMessage {
            id: "1".into(),
            sender: format!("Mallory{OSC52}"),
            body: format!("hello{OSC52}world"),
            timestamp: "12:00".into(),
            timestamp_millis: 0,
            is_outgoing: false,
            is_read: true,
            db_id: Some(1),
            attachments: Vec::new(),
            reply_preview: Some(format!("quoted{OSC52}")),
            reply_sender: Some(format!("Eve{OSC52}")),
            reactions: HashMap::from([(format!("👍{OSC52}"), 1)]),
            view_once: false,
        };
        state.conversations.push(ConversationSummary {
            id: "c1".into(),
            name: format!("Mallory{OSC52}"),
            last_message: format!("preview{OSC52}"),
            last_timestamp: "12:00".into(),
            last_timestamp_millis: Some(0),
            unread_count: 1,
            is_group: false,
            thread_id: Some(1),
            entity_id: None,
            is_pinned: false,
            is_muted: false,
        });
        state.active_chat = Some(ActiveChat {
            conversation_id: "c1".into(),
            name: format!("Mallory{OSC52}"),
            messages: vec![message],
            is_group: false,
        });
        state.navigation = NavigationState::Chat;
        state
    }

    #[test]
    fn rendered_text_contains_no_escape_sequences() {
        let screen = render_to_string(&hostile_state());
        assert!(screen.contains("Mallory"), "the test state did not render");
        let controls: Vec<char> = screen.chars().filter(|c| c.is_control()).collect();
        assert!(
            controls.is_empty(),
            "control characters reached the terminal: {controls:?}"
        );
    }
}
