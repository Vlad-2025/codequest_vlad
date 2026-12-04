# SecureTasks

Self-hosted, end-to-end-secured task manager: one server per company, Android client.

## Status
- **Milestone 1 (done):** company CA, TLS 1.3 only, CA pinned on the phone, client certificates.
- **Milestone 2a (done):** accounts.
  - First account + one-time setup code -> **admin**. Later accounts -> **member**.
  - Email verification code (demo inbox: Mailpit, http://127.0.0.1:8025).
  - The **server signs the phone's certificate** during registration (no more sign-client.sh).
  - Sign-in = password + this phone's certificate -> 12-hour session that only works from this phone.
  - 5 wrong codes or passwords -> blocked (code: start again; password: 15 minutes).
- **Milestone 2b (done):** encrypted local database (SQLCipher) on the phone.
  - Holds the account settings and the session (you stay signed in for up to 12 hours).
  - Its key is wrapped by a Keystore key (StrongBox if available) usable only while unlocked.
  - "Forget server" destroys that key: the database file becomes unreadable (crypto-shredding).
  - Demo proof: `adb exec-out run-as dev.securetasks.app cat databases/acct_default.db | head -c 64 | xxd`
    shows random bytes, not the "SQLite format 3" header of a normal database.

- **Milestone 3a (done):** organisation.
  - Signed-in people invite an email address as **reports to me** (subordinate) or **equal**.
  - Invites expire after 7 days (then deleted). Once the admin exists, registration is invite-only.
  - Accept / decline in the app. Accepting creates the relation; loops in the hierarchy are refused.
  - "People" shows everyone and how they relate to you.

- **Account switcher (done):** several accounts on one phone, for testing and the demo.
  - Each account has its own TLS key, certificate, encrypted database and session.
  - Coloured account bar at the top; a coloured stripe shows the active account on the mirror.
  - Opening an enrollment or invite link ADDS an account; it never replaces one.
  - "Remove this account from the phone" destroys that account's keys and database.

- **Milestone 3b (this step):** signed memberships.
  - Registering through an invite link accepts that invite automatically.
  - Every account gets a personal **signing key** (StrongBox if available; fingerprint for every use).
  - Newcomers are **pending** until the person who invited them (or the admin) approves them:
    compare the **safety code**, then **Approve with fingerprint**. The phone signs
    "<approver> confirms <newcomer> uses key <hash>". Pending people can't invite anyone.
  - Every phone checks every approval signature up to the admin's key, which it remembers the first
    time it sees it. People show ✓ verified, ⏳ waiting, or ⚠ not proven.
  - Demo attack: `docker compose exec db psql -U securetasks -c "update users set membership='certified' where email='<pending person>'"`
    then Refresh: the server now says "certified", every phone still shows ⚠ (no valid signature).
  - Moving the admin account to another phone/slot creates a new admin key: phones that saw the old one
    show "admin key CHANGED" (production path: an admin key rotation ceremony).

## Layout
```
app/      Android client (Compose)
shared/   plain Kotlin: protocol DTOs, enrollment link, policy constants
server/   Ktor API (built on the host, copied into a small JRE image)
infra/    docker-compose.yml, Caddyfile, scripts/, secrets/ (generated, git-ignored)
```

## One-time setup
1. Gradle wrapper from SecProbe **in this folder**: `gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.jar`.
2. `local.properties`: `sdk.dir=/home/<you>/android-sdk`
3. `infra/scripts/install.sh` (once; creates the company CA, certificates, enrollment link).

## Every session (Android Studio Terminal tab, in this folder)
```bash
infra/scripts/dev-up.sh                 # build server, start containers, run 13 checks
adb reverse tcp:8443 tcp:8443           # again whenever the phone reconnects
```
Install/update the app: Android Studio **Run ▶**, or
`./gradlew :app:assembleDebug && adb install -r app/build/outputs/apk/debug/app-debug.apk`

## Create the admin account (first time)
1. Setup code: `cd infra && docker compose exec api cat /data/setup-code.txt`
2. App: email, password (10+ characters), setup code -> **Send verification code**
3. Code: open http://127.0.0.1:8025 on the laptop -> type it in the app -> **Confirm**
4. You're signed in as **admin**. **Check session** proves the token + certificate pairing.

## Try the invite + approval flow
1. As admin: **Send invite** to `someone@mail.com`, "Reports to me". The email is in Mailpit.
2. Open the link from the email on the phone:
   `adb shell "am start -a android.intent.action.VIEW -d '<link>'"` -> **Trust and add account**.
3. In the new account: create `someone@mail.com` (no setup code) -> code from Mailpit.
   The invite is accepted automatically; "Your membership" shows ⏳ and a safety code.
4. Switch to the admin in the account bar -> **Waiting for your approval** shows someone@mail.com with
   the same safety code -> **Approve with fingerprint**.
5. Switch back: ✓ Approved: admin. Both accounts see each other as verified.

## Useful
- Logs: `cd infra && docker compose logs -f api caddy`
- DB: `cd infra && docker compose exec db psql -U securetasks -c "select email, role from users"`
- Stop: `docker compose down` (keeps data) · wipe everything: `docker compose down -v`
- Updating from a new zip: `unzip -o` over this folder from its parent. The zip never contains
  `infra/secrets/` or the wrapper files, so your CA and phone stay valid.
