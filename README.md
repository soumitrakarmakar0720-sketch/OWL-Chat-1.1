# OWL CHAT — experimental prototype
Deploy on Render from a GitHub repository containing these files. Use Python runtime, build `pip install -r requirements.txt`, start `gunicorn app:app`. Set SECRET_KEY to a strong random value and DATABASE_URL to a PostgreSQL connection string (e.g. Neon). HTTPS is required for browser Web Crypto. Local development can use SQLite and localhost.

Create two accounts in separate browser profiles and compare the displayed security code in person before exchanging messages. The server stores public keys and ciphertext. Private keys are stored in browser localStorage; clearing it loses access. This is an experimental static ECDH/AES-GCM design, not Signal Protocol. No forward secrecy, multi-device recovery, replay protection, hardened key storage, rate limiting or independent security audit. A compromised server can deliver malicious JavaScript. Do not use for sensitive communications or public production deployment. Polling provides near-real-time text only. Groups, attachments, calls, push notifications and installable PWA are not implemented. Test deployment and browser compatibility before use.

## Ultimate update
Encrypted attachments up to 5 MiB, account username/password changes, contact search and persistent dark mode. Existing database schema unchanged. Keep original browser keys. Static ECDH has no forward secrecy; this is not an audited production messenger. Attachments are stored as ciphertext in PostgreSQL; monitor database usage. No native apps, group chats or calls in this release.

Multi-device: existing users must sign in on original browser first. Password-wrapped key backup uses PBKDF2-SHA256 and AES-GCM. Server receives login password, so this is not a server-resistant key recovery protocol. No forward secrecy.
