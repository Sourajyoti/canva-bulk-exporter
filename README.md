# Canva Bulk Exporter





A lightweight, interactive desktop web app built in Python for bulk-exporting Canva folders and nested subfolders. Sign in securely with your Canva account (OAuth 2.0 PKCE), preview every detected design, mix and match export formats per file or in batches, and download everything in parallel while mirroring your Canva folder structure.

<img width="1366" height="1468" alt="screenshot" src="https://github.com/user-attachments/assets/f0e679d1-f7a8-42a5-a1ea-4c1564cb35ec" />


## Features

- **Built-in OAuth 2.0 PKCE Login** — Sign in via your browser with automatic token refresh (no manual token copying required).
- **Recursive Folder & Subfolder Scanning** — Scans a target folder (or your entire `root` Projects library) and lists every design with thumbnail previews.
- **Per-Design & Batch Format Picker** — Export some designs as high-res PNG, others as PDF, JPG, PPTX, MP4, or GIF in a single run.
- **Parallel Export Workers** — Run 1 to 8 concurrent workers (default: 3) with automatic HTTP 429 rate-limit backoff and retries.
- **Folder Structure Mirroring & Resume** — Recreates your Canva subfolder hierarchy locally and optionally skips files that already exist.
- **Minimal Dependencies** — Uses Python's standard library plus `requests`; no Node.js, Electron, or heavy GUI frameworks required.

## Supported Export Formats

| Format | Key Options | Notes |
| :--- | :--- | :--- |
| **PNG** | Target width (default `3840px` / 4K), native size, lossless, transparent background, single-image merge | Aspect ratio is preserved automatically when only width is set |
| **PDF** | Pro/Regular quality, paper size (`Auto`, `A4`, `A3`, `Letter`, `Legal`) | Exports multi-page designs as a single PDF |
| **JPG** | Quality (`1–100`, default `95`), target width or native size | Ideal for smaller web-ready image exports |
| **PPTX** | Native PowerPoint export | Supported for Canva Presentations |
| **MP4** | `4K` or `1080p` (horizontal or vertical) | Supported for video/animated designs |
| **GIF** | Pro/Regular quality | Supported for animated designs |

> **Plan Note:** Pro export quality, transparent PNG backgrounds, and upscaling beyond 1.125× require a paid Canva plan (Canva Pro, Teams, or Enterprise). On a Free plan, switch **Export Quality** to **Regular** and check **Use native design dimensions**.

## Prerequisites

- **Python 3.9 or higher** — Download from [python.org/downloads](https://www.python.org/downloads/) (on Windows, check **Add python.exe to PATH** during installation).
- A **Canva account** and a free **Canva Developer Portal** app (takes ~2 minutes to set up).

## Step 1: Set Up a Canva Developer App (One-Time)

1. Go to the [Canva Developer Portal](https://www.canva.com/developers/) and click **Create an app**.
2. Choose **Users sign in with Canva**, give it a short name (e.g., `Bulk Exporter`), accept the terms, and continue.
3. On the app's **Overview** page, open **Outside Canva** → **Go to setup**, and choose **Canva REST APIs**.
4. Copy your **Client ID**, then click **Generate secret** and copy your **Client Secret** (Canva only displays the secret once).
5. Under **Authentication / Authorized redirect URLs**, add this exact URL (no trailing slash) and save:
   ```text
   http://127.0.0.1:3001/oauth/redirect
   ```
6. Under **Scopes**, enable these three read-only permissions and save:
   - `folder:read`
   - `design:meta:read`
   - `design:content:read`

> You do **not** need to submit or publish the app under **Release**. Keeping the app in **Draft** status works immediately for your own Canva account.

## Step 2: Install and Run

1. Clone this repository:
   ```bash
   git clone https://github.com/Sourajyoti/canva-bulk-exporter.git
   cd canva-bulk-exporter
   ```
2. Install the single dependency:
   ```bash
   pip install -r requirements.txt
   ```
3. Launch the app:
   ```bash
   python canva_bulk_exporter.py
   ```
4. Your browser will open `http://127.0.0.1:3001` automatically. Keep the terminal window open while using the app (press `Ctrl + C` to stop it).

### Optional Command-Line Flags

```bash
# Run on a different local port (update your Canva Redirect URL to match)
python canva_bulk_exporter.py --port 3001

# Start the server without auto-opening a browser tab
python canva_bulk_exporter.py --no-browser
```

## Step 3: Export Your Designs

1. **Connect Canva:** Paste your **Client ID** and **Client Secret** in Step 1 of the UI and click **Sign in with Canva**, then approve the prompt in the Canva tab.
2. **Scan a Folder:** Pick a top-level folder from the dropdown (or paste any Canva folder ID), leave **Include all nested subfolders** checked, and click **Scan Folder**.
3. **Choose Formats:** Use the search box or subfolder filter to narrow results, adjust formats per design, or select a group and click **Apply to Selected**.
4. **Download:** Pick an output directory, choose your quality and **Parallel Workers** count (3 is recommended), and click **Export Selected**.

## Privacy & Security

- This app runs **100% locally** on `127.0.0.1` and talks directly to Canva's official API (`api.canva.com`).
- Your Client ID, Client Secret, and OAuth tokens are stored locally in your user home directory (`~/.canva_bulk_exporter.json`), outside this repository folder.
- Never commit your `.canva_bulk_exporter.json` file or paste your Client Secret into public code.

## Troubleshooting

- **`python` or `pip` is not recognized (Windows):** Re-run the Python installer and make sure **Add python.exe to PATH** is checked, then open a new PowerShell window.
- **`Invalid redirect_uri` during Canva sign-in:** Confirm the Redirect URL in your Canva Developer Portal matches `http://127.0.0.1:3001/oauth/redirect` exactly (no `https`, no trailing slash).
- **`license_required` error on export:** Switch **Export Quality** to **Regular**, uncheck **Transparent PNG background**, and check **Use native design dimensions**.
- **Rate limit (HTTP 429) on very large folders:** Lower **Parallel Workers** to `2` or `3`; the app automatically retries with exponential backoff.

## License

This project is licensed under the MIT License. See `LICENSE` for details.
