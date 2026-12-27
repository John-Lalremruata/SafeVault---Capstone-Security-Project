-- SafeVault Database Schema
-- Designed for parameterized queries to prevent SQL Injection

CREATE TABLE IF NOT EXISTS Users (
    UserID INTEGER PRIMARY KEY AUTOINCREMENT,
    Username VARCHAR(100) NOT NULL UNIQUE,
    Email VARCHAR(100) NOT NULL UNIQUE,
    PasswordHash VARCHAR(256) NOT NULL,
    Role VARCHAR(30) NOT NULL DEFAULT 'User',
    CreatedAtUtc DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
