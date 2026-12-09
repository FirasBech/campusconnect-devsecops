"""Initialise la base campusconnect.db avec des donnees de demonstration.

Usage : python init_db.py
"""
import sqlite3
from pathlib import Path

from werkzeug.security import generate_password_hash

DB_PATH = Path(__file__).parent / "campusconnect.db"
SCHEMA_PATH = Path(__file__).parent / "schema.sql"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text())

    users = [
        ("admin", generate_password_hash("Admin#2024"), "admin@campusconnect.local", "admin", "Administrateur du club.", None),
        ("alice", generate_password_hash("alice123"), "alice@example.com", "user", "Etudiante en 3eme annee.", None),
        ("bob", generate_password_hash("bob123"), "bob@example.com", "user", "Tresorier du club robotique.", None),
    ]
    conn.executemany(
        "INSERT INTO users (username, password_hash, email, role, bio, campusid_username) VALUES (?, ?, ?, ?, ?, ?)",
        users,
    )

    events = [
        ("Hackathon securite", "48h pour casser (legalement) des applications web.", "2026-12-15", 40),
        ("Conference JWT en pratique", "Tour d'horizon des attaques et defenses JWT.", "2026-12-20", 100),
        ("Atelier OAuth", "Mise en place d'un flux Authorization Code avec PKCE.", "2027-01-10", 30),
    ]
    conn.executemany(
        "INSERT INTO events (title, description, event_date, capacity) VALUES (?, ?, ?, ?)",
        events,
    )

    registrations = [
        (1, 2, 1, "Vient avec son portable de competition."),
        (2, 3, 0, ""),
    ]
    conn.executemany(
        "INSERT INTO registrations (event_id, user_id, paid, notes) VALUES (?, ?, ?, ?)",
        registrations,
    )

    # Comptes du mock CampusID (fournisseur tiers), independants des comptes locaux
    campusid_accounts = [
        ("alice.campusid", "Alice (CampusID)"),
        ("bob.campusid", "Bob (CampusID)"),
        ("victime.campusid", "Victime Demo (CampusID)"),
    ]
    conn.executemany(
        "INSERT INTO campusid_accounts (username, display_name) VALUES (?, ?)",
        campusid_accounts,
    )

    conn.commit()
    conn.close()
    print(f"Base initialisee : {DB_PATH}")
    print("Comptes locaux    : admin/Admin#2024, alice/alice123, bob/bob123")
    print("Comptes CampusID  : alice.campusid, bob.campusid, victime.campusid (pas de mot de passe, mock)")


if __name__ == "__main__":
    init_db()
