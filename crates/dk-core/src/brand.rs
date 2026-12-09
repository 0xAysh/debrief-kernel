//! Product-branded defaults isolated in one place (`CON-01`).

/// All product-branded default filenames and directory names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrandConfig {
    /// Default hidden data directory name under `$HOME`.
    pub default_data_dir_name: &'static str,
    /// Default SQLite database filename inside `$MEM_HOME`.
    pub default_db_filename: &'static str,
    /// Default Unix domain socket filename inside `$MEM_HOME`.
    pub default_socket_filename: &'static str,
}

impl BrandConfig {
    /// Default hidden data directory name (`CON-01`).
    pub const DEFAULT_DATA_DIR_NAME: &'static str = ".debrief-kernel";
    /// Default SQLite database filename (`CON-01`).
    pub const DEFAULT_DB_FILENAME: &'static str = "store.db";
    /// Default Unix domain socket filename (`CON-01`).
    pub const DEFAULT_SOCKET_FILENAME: &'static str = "memd.sock";
}

impl Default for BrandConfig {
    fn default() -> Self {
        Self {
            default_data_dir_name: Self::DEFAULT_DATA_DIR_NAME,
            default_db_filename: Self::DEFAULT_DB_FILENAME,
            default_socket_filename: Self::DEFAULT_SOCKET_FILENAME,
        }
    }
}
