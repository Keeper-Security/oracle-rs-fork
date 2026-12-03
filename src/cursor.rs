//! Scrollable cursor support for Oracle connections
//!
//! This module provides types for scrollable cursors that allow
//! bidirectional navigation through result sets.
//!
//! # Example
//!
//! ```rust,ignore
//! use oracle_rs::{Connection, ScrollableCursor, FetchOrientation};
//!
//! let conn = Connection::connect("localhost:1521/ORCLPDB1", "user", "pass").await?;
//!
//! // Open a scrollable cursor
//! let mut cursor = conn.open_scrollable_cursor(
//!     "SELECT * FROM employees ORDER BY employee_id"
//! ).await?;
//!
//! // Navigate to different positions
//! let first_row = cursor.scroll(FetchOrientation::First, 0).await?;
//! let last_row = cursor.scroll(FetchOrientation::Last, 0).await?;
//! let row_5 = cursor.scroll(FetchOrientation::Absolute, 5).await?;
//!
//! // Close the cursor
//! cursor.close().await?;
//! ```

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::constants::FetchOrientation;
use crate::row::Row;
use crate::statement::ColumnInfo;

#[derive(Debug, Default)]
pub(crate) struct CursorCloseQueue(Mutex<Vec<u16>>);

impl CursorCloseQueue {
    pub(crate) fn pending(&self) -> MutexGuard<'_, Vec<u16>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn push(&self, cursor_id: u16) {
        if cursor_id != 0 {
            self.pending().push(cursor_id);
        }
    }

    pub(crate) fn lease(self: &Arc<Self>, cursor_id: u16) -> Option<Arc<CursorLease>> {
        (cursor_id != 0).then(|| Arc::new(self.close_on_drop(cursor_id)))
    }

    pub(crate) fn close_on_drop(self: &Arc<Self>, cursor_id: u16) -> CursorLease {
        CursorLease {
            cursor_id,
            queue: Arc::downgrade(self),
        }
    }
}

/// Shared by every batch or dependent result that keeps a server cursor open.
#[derive(Debug)]
pub(crate) struct CursorLease {
    pub(crate) cursor_id: u16,
    queue: Weak<CursorCloseQueue>,
}

impl CursorLease {
    pub(crate) fn belongs_to(&self, queue: &Arc<CursorCloseQueue>) -> bool {
        std::ptr::eq(self.queue.as_ptr(), Arc::as_ptr(queue))
    }

    pub(crate) fn matches(&self, cursor_id: u16, queue: &Arc<CursorCloseQueue>) -> bool {
        self.cursor_id == cursor_id && self.belongs_to(queue)
    }
}

impl Drop for CursorLease {
    fn drop(&mut self) {
        if self.cursor_id == 0 {
            return;
        }
        if let Some(queue) = self.queue.upgrade() {
            queue.push(self.cursor_id);
        }
    }
}

/// A scrollable cursor for navigating result sets
///
/// Scrollable cursors allow moving forward and backward through result sets,
/// jumping to specific positions, and fetching from various positions.
/// This incurs additional overhead on the server to maintain cursor state.
#[derive(Debug)]
pub struct ScrollableCursor {
    /// Cursor ID on the server
    pub(crate) cursor_id: u16,
    pub(crate) cursor_lease: Option<Arc<CursorLease>>,
    /// Column metadata
    pub(crate) columns: Vec<ColumnInfo>,
    /// Whether the cursor is open
    pub(crate) is_open: bool,
    /// Current row position (1-based, 0 means before first row)
    pub(crate) position: i64,
    /// Total row count (if known)
    pub(crate) row_count: Option<u64>,
}

impl ScrollableCursor {
    /// Create a new scrollable cursor
    pub(crate) fn new(
        cursor_id: u16,
        columns: Vec<ColumnInfo>,
        cursor_lease: Option<Arc<CursorLease>>,
    ) -> Self {
        Self {
            cursor_id,
            cursor_lease,
            columns,
            is_open: true,
            position: 0,
            row_count: None,
        }
    }

    /// Get the cursor ID
    pub fn cursor_id(&self) -> u16 {
        self.cursor_id
    }

    /// Get column metadata
    pub fn columns(&self) -> &[ColumnInfo] {
        &self.columns
    }

    /// Check if the cursor is open
    pub fn is_open(&self) -> bool {
        self.is_open
    }

    /// Get the current position (1-based)
    pub fn position(&self) -> i64 {
        self.position
    }

    /// Get the total row count if known
    pub fn row_count(&self) -> Option<u64> {
        self.row_count
    }

    /// Mark the cursor as closed
    pub(crate) fn mark_closed(&mut self) {
        self.is_open = false;
        self.cursor_lease = None;
    }

    /// Update position after a scroll operation
    pub(crate) fn update_position(&mut self, new_position: i64) {
        self.position = new_position;
    }
}

/// Options for creating scrollable cursors
#[derive(Debug, Clone, Default)]
pub struct ScrollableCursorOptions {
    /// Array size for batch fetching
    pub array_size: u32,
}

impl ScrollableCursorOptions {
    /// Create new scrollable cursor options
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the array size
    pub fn with_array_size(mut self, size: u32) -> Self {
        self.array_size = size;
        self
    }
}

/// Result from a scroll operation
#[derive(Debug)]
pub struct ScrollResult {
    /// The rows fetched
    pub rows: Vec<Row>,
    /// New cursor position after scroll
    pub position: i64,
    /// Whether the cursor hit the beginning
    pub at_beginning: bool,
    /// Whether the scroll moved past the last row: no row came back and the
    /// server reported no more data (ORA-01403). A scroll that returns the
    /// last row (`Last`, or `Next` onto it) is not at the end yet.
    pub at_end: bool,
}

impl ScrollResult {
    /// Create a new scroll result
    pub fn new(rows: Vec<Row>, position: i64) -> Self {
        Self {
            rows,
            position,
            at_beginning: false,
            at_end: false,
        }
    }

    /// Get the first row if any
    pub fn first(&self) -> Option<&Row> {
        self.rows.first()
    }

    /// Check if no rows were returned
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Get the number of rows returned
    pub fn len(&self) -> usize {
        self.rows.len()
    }
}

/// Scroll mode for Python-compatible API
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollMode {
    /// Move to first row
    First,
    /// Move to last row
    Last,
    /// Move relative to current position (default)
    Relative,
    /// Move to absolute position
    Absolute,
}

impl Default for ScrollMode {
    fn default() -> Self {
        Self::Relative
    }
}

impl From<ScrollMode> for FetchOrientation {
    fn from(mode: ScrollMode) -> Self {
        match mode {
            ScrollMode::First => FetchOrientation::First,
            ScrollMode::Last => FetchOrientation::Last,
            ScrollMode::Relative => FetchOrientation::Relative,
            ScrollMode::Absolute => FetchOrientation::Absolute,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::OracleType;

    #[test]
    fn test_scrollable_cursor_creation() {
        let columns = vec![
            ColumnInfo::new("ID", OracleType::Number),
            ColumnInfo::new("NAME", OracleType::Varchar),
        ];
        let cursor = ScrollableCursor::new(123, columns, None);

        assert_eq!(cursor.cursor_id(), 123);
        assert_eq!(cursor.columns().len(), 2);
        assert!(cursor.is_open());
        assert_eq!(cursor.position(), 0);
    }

    #[test]
    fn test_scrollable_cursor_close() {
        let mut cursor = ScrollableCursor::new(1, Vec::new(), None);
        assert!(cursor.is_open());
        cursor.mark_closed();
        assert!(!cursor.is_open());
    }

    #[test]
    fn test_scroll_result() {
        let rows = vec![Row::new(vec![crate::row::Value::Integer(1)])];
        let result = ScrollResult::new(rows, 5);

        assert_eq!(result.len(), 1);
        assert!(!result.is_empty());
        assert_eq!(result.position, 5);
        assert!(result.first().is_some());
    }

    #[test]
    fn test_scroll_mode_conversion() {
        assert_eq!(FetchOrientation::from(ScrollMode::First), FetchOrientation::First);
        assert_eq!(FetchOrientation::from(ScrollMode::Last), FetchOrientation::Last);
        assert_eq!(FetchOrientation::from(ScrollMode::Relative), FetchOrientation::Relative);
        assert_eq!(FetchOrientation::from(ScrollMode::Absolute), FetchOrientation::Absolute);
    }

    #[test]
    fn test_scrollable_cursor_options() {
        let opts = ScrollableCursorOptions::new()
            .with_array_size(50);
        assert_eq!(opts.array_size, 50);
    }
}
