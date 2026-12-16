// Spotify Playlist Generator
// OAuth 2.0 mit PKCE + Refresh-Token + CSRF-Schutz (state)
// + Playlist-Erstellung aus TXT-Dateien per Drag & Drop
// + Public/Private-Toggle, Fortschrittsanzeige, Clear-All

const CLIENT_ID = "b7a1cad39a6e4ec6b3a82511b6b5e682";

const REDIRECT_URI =
    "https://christian-k80.github.io/spotify-playlist-generator/";

const SCOPES = [
    "playlist-modify-public",
    "playlist-modify-private",
    "playlist-read-private",
    "playlist-read-collaborative",
    // Für "Get Playback State" (GET /me/player) auf der Startseite.
    "user-read-playback-state"
];

// Anzahl Titel pro Seite beim paginierten Abrufen einer Playlist
// für den Export.
const EXPORT_PAGE_SIZE = 100;

// Spaltenreihenfolge der exportierten TXT-Datei.
const EXPORT_COLUMNS = [
    "Track URI",
    "Track Name",
    "Album Name",
    "Artist Name(s)",
    "Release Date",
    "Duration (ms)",
    "Explicit",
    "Genres",
    "ISRC",
    "Album Cover URL"
];

// Maximale Anzahl an Wiederholungsversuchen bei 429 (Rate Limit),
// bevor abgebrochen wird.
const MAX_RATE_LIMIT_RETRIES = 8;

// Spotify erlaubt maximal 100 Titel pro Anfrage beim Hinzufügen
// zu einer Playlist.
const ADD_TRACKS_BATCH_SIZE = 100;

// Bewusste kleine Pause zwischen den einzelnen Künstler-Anfragen
// beim Genre-Abgleich im Export (siehe Kommentar dort) - senkt das
// Risiko, Spotifys Kurzzeit-Rate-Limit zu treffen.
const ARTIST_LOOKUP_DELAY_MS = 60;

// Nach dieser Zeit ohne Antwort wird eine einzelne Anfrage abgebrochen.
const FETCH_TIMEOUT_MS = 15000;

// Der Access Token wird schon dieses viele Sekunden VOR dem
// eigentlichen Ablauf erneuert, damit ein Request nicht mitten in
// der Ausführung mit 401 fehlschlägt.
const TOKEN_REFRESH_MARGIN_SECONDS = 60;

// Spotify-übliche Obergrenze für Playlist-Namen in der UI.
const MAX_PLAYLIST_NAME_LENGTH = 100;

// Wie lange der grüne "Erfolgs-Puls" auf einer Card sichtbar bleibt.
const SUCCESS_PULSE_DURATION_MS = 900;


// --------------------------------------------------
// PKCE
// --------------------------------------------------

function generateRandomString(length) {

    const characters =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

    let result = "";
    const randomValues = new Uint8Array(length);
    crypto.getRandomValues(randomValues);

    for (let i = 0; i < length; i++) {
        result += characters[randomValues[i] % characters.length];
    }

    return result;
}


async function generateCodeChallenge(codeVerifier) {

    const data = new TextEncoder().encode(codeVerifier);
    const digest = await crypto.subtle.digest("SHA-256", data);

    return btoa(String.fromCharCode(...new Uint8Array(digest)))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
}


// --------------------------------------------------
// Token-Speicherung
// --------------------------------------------------

function storeTokenData(data) {

    sessionStorage.setItem("spotify_access_token", data.access_token);

    if (data.refresh_token) {
        sessionStorage.setItem("spotify_refresh_token", data.refresh_token);
    }

    if (data.expires_in) {
        const expiresAt = Date.now() + data.expires_in * 1000;
        sessionStorage.setItem("spotify_token_expires_at", String(expiresAt));
    }
}


function getStoredAccessToken() {
    return sessionStorage.getItem("spotify_access_token");
}


function getStoredRefreshToken() {
    return sessionStorage.getItem("spotify_refresh_token");
}


function isAccessTokenExpired() {

    const expiresAt = sessionStorage.getItem("spotify_token_expires_at");

    if (!expiresAt) {
        return true;
    }

    return Date.now() > (Number(expiresAt) - TOKEN_REFRESH_MARGIN_SECONDS * 1000);
}


function clearAllAuthData() {

    sessionStorage.removeItem("spotify_access_token");
    sessionStorage.removeItem("spotify_refresh_token");
    sessionStorage.removeItem("spotify_token_expires_at");
    sessionStorage.removeItem("spotify_code_verifier");
    sessionStorage.removeItem("spotify_oauth_state");
}


// --------------------------------------------------
// Spotify Login
// --------------------------------------------------

async function loginWithSpotify() {

    const codeVerifier = generateRandomString(64);
    const codeChallenge = await generateCodeChallenge(codeVerifier);
    const state = generateRandomString(16);

    sessionStorage.setItem("spotify_code_verifier", codeVerifier);
    sessionStorage.setItem("spotify_oauth_state", state);

    const authorizationUrl = new URL("https://accounts.spotify.com/authorize");

    authorizationUrl.searchParams.set("client_id", CLIENT_ID);
    authorizationUrl.searchParams.set("response_type", "code");
    authorizationUrl.searchParams.set("redirect_uri", REDIRECT_URI);
    authorizationUrl.searchParams.set("scope", SCOPES.join(" "));
    authorizationUrl.searchParams.set("state", state);
    authorizationUrl.searchParams.set("code_challenge_method", "S256");
    authorizationUrl.searchParams.set("code_challenge", codeChallenge);

    // Erzwingt, dass Spotify den Login-/Freigabe-Dialog immer zeigt,
    // statt eine im Browser bereits bestehende Sitzung automatisch
    // wiederzuverwenden - so lässt sich bewusst ein anderes Konto
    // wählen, statt versehentlich mit dem "falschen" verbunden zu
    // bleiben (siehe das 403-Problem mit dem Developer-Dashboard-
    // Nutzerlimit).
    authorizationUrl.searchParams.set("show_dialog", "true");

    window.location.href = authorizationUrl.toString();
}


// --------------------------------------------------
// Code gegen Access Token tauschen
// --------------------------------------------------

async function exchangeCodeForToken(code) {

    const codeVerifier = sessionStorage.getItem("spotify_code_verifier");

    if (!codeVerifier) {
        throw new Error("PKCE code verifier missing.");
    }

    const body = new URLSearchParams();

    body.append("client_id", CLIENT_ID);
    body.append("grant_type", "authorization_code");
    body.append("code", code);
    body.append("redirect_uri", REDIRECT_URI);
    body.append("code_verifier", codeVerifier);

    const response = await fetch("https://accounts.spotify.com/api/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString()
    });

    if (!response.ok) {
        throw new Error("Login failed.");
    }

    const data = await response.json();

    storeTokenData(data);
    sessionStorage.removeItem("spotify_code_verifier");

    return data;
}


// --------------------------------------------------
// Access Token per Refresh Token erneuern
// --------------------------------------------------

async function refreshAccessToken() {

    const refreshToken = getStoredRefreshToken();

    if (!refreshToken) {
        return null;
    }

    const body = new URLSearchParams();

    body.append("client_id", CLIENT_ID);
    body.append("grant_type", "refresh_token");
    body.append("refresh_token", refreshToken);

    try {

        const response = await fetch("https://accounts.spotify.com/api/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: body.toString()
        });

        if (!response.ok) {
            return null;
        }

        const data = await response.json();

        storeTokenData(data);

        return data.access_token;

    } catch (error) {

        console.error("Refresh failed:", error);
        return null;
    }
}


async function getValidAccessToken() {

    const accessToken = getStoredAccessToken();

    if (!accessToken) {
        return null;
    }

    if (!isAccessTokenExpired()) {
        return accessToken;
    }

    const refreshedToken = await refreshAccessToken();

    if (!refreshedToken) {
        clearAllAuthData();
        return null;
    }

    return refreshedToken;
}


// --------------------------------------------------
// Rückkehr von Spotify verarbeiten
// --------------------------------------------------

async function handleAuthorizationCallback() {

    const url = new URL(window.location.href);
    const code = url.searchParams.get("code");
    const error = url.searchParams.get("error");
    const returnedState = url.searchParams.get("state");

    if (error) {

        document.getElementById("login-status").textContent =
            "Login cancelled.";

        clearAllAuthData();
        window.history.replaceState({}, document.title, REDIRECT_URI);
        return;
    }

    if (!code) {
        return;
    }

    const expectedState = sessionStorage.getItem("spotify_oauth_state");

    if (!returnedState || returnedState !== expectedState) {

        document.getElementById("login-status").textContent =
            "Security check failed. Please log in again.";

        clearAllAuthData();
        window.history.replaceState({}, document.title, REDIRECT_URI);
        return;
    }

    sessionStorage.removeItem("spotify_oauth_state");

    try {

        document.getElementById("login-status").textContent =
            "Connecting...";

        await exchangeCodeForToken(code);

        window.history.replaceState({}, document.title, REDIRECT_URI);

        await updateLoginStatus();

    } catch (error) {

        console.error(error);

        document.getElementById("login-status").textContent =
            "Login failed.";

        clearAllAuthData();
    }
}


// Lädt das Profil des aktuell verbundenen Nutzers.
async function fetchCurrentUserProfile() {

    try {

        const response = await fetchSpotifyApi(
            "https://api.spotify.com/v1/me",
            { method: "GET" }
        );

        if (!response.ok) {
            return null;
        }

        return await response.json();

    } catch (error) {

        console.error("Profile could not be loaded:", error);
        return null;
    }
}


// --------------------------------------------------
// Login-Status
// --------------------------------------------------

async function updateLoginStatus() {

    const status = document.getElementById("login-status");
    const button = document.getElementById("login-button");
    const avatar = document.getElementById("profile-picture");

    const accessToken = await getValidAccessToken();

    if (accessToken) {

        const profile = await fetchCurrentUserProfile();
        const displayName = profile?.display_name;
        const avatarUrl = profile?.images?.[0]?.url;

        status.textContent = displayName ?
            `Connected as ${displayName}.` :
            "Connected. Let's go.";

        if (avatarUrl) {
            avatar.src = avatarUrl;
            avatar.hidden = false;
        } else {
            avatar.hidden = true;
            avatar.removeAttribute("src");
        }

        button.textContent = "Disconnect";
        button.disabled = false;
        button.dataset.connected = "true";

        setPlaybackSectionVisible(true);

    } else {

        status.textContent = "Not connected yet.";
        avatar.hidden = true;
        avatar.removeAttribute("src");
        button.textContent = "Connect with Spotify";
        button.disabled = false;
        button.dataset.connected = "false";

        setPlaybackSectionVisible(false);
    }
}


// Trennt die Verbindung: löscht alle lokal gespeicherten Tokens.
// Der Access Token bei Spotify selbst wird dadurch nicht widerrufen
// (Spotify bietet dafür keinen öffentlichen Endpunkt) - beim
// nächsten "Connect" fragt Spotify ggf. erneut nach Zustimmung.
function disconnectFromSpotify() {

    clearAllAuthData();
    updateLoginStatus();
}


// Reagiert auf den Klick des Login-Buttons je nach aktuellem
// Verbindungsstatus: verbunden -> trennen, sonst -> Login starten.
async function handleLoginButtonClick() {

    const button = document.getElementById("login-button");

    if (button.dataset.connected === "true") {
        disconnectFromSpotify();
    } else {
        await loginWithSpotify();
    }
}


// --------------------------------------------------
// Spotify Track URI erkennen
// --------------------------------------------------

function extractTrackId(input) {

    const value = input.trim();

    const uriMatch = value.match(/^spotify:track:([a-zA-Z0-9]+)$/);

    if (uriMatch) {
        return uriMatch[1];
    }

    try {

        const url = new URL(value);

        if (url.hostname === "open.spotify.com") {

            const pathParts = url.pathname.split("/");
            const trackIndex = pathParts.indexOf("track");

            if (trackIndex !== -1 && pathParts[trackIndex + 1]) {
                return pathParts[trackIndex + 1];
            }
        }

    } catch {
        // Keine gültige URL
    }

    if (/^[a-zA-Z0-9]{22}$/.test(value)) {
        return value;
    }

    return null;
}


// --------------------------------------------------
// Track-Zeilen parsen (für Textfeld UND für Dateien)
// --------------------------------------------------

function parseTrackLines(text) {

    const lines = text
        .split(/\r?\n/)
        .map(line => line.trim())
        .filter(line => line !== "");

    const rawTrackIds = [];
    const invalidEntries = [];

    for (const line of lines) {

        const trackId = extractTrackId(line);

        if (trackId) {
            rawTrackIds.push(trackId);
        } else {
            invalidEntries.push(line);
        }
    }

    const trackIds = [...new Set(rawTrackIds)];
    const duplicateCount = rawTrackIds.length - trackIds.length;

    return { trackIds, invalidEntries, duplicateCount };
}


// --------------------------------------------------
// Playlist-Export
// --------------------------------------------------

// Erkennt eine Playlist-ID aus einer Spotify-URI, einer
// open.spotify.com-URL oder einer direkt eingegebenen ID.
function extractPlaylistId(input) {

    const value = input.trim();

    const uriMatch = value.match(/^spotify:playlist:([a-zA-Z0-9]+)$/);

    if (uriMatch) {
        return uriMatch[1];
    }

    try {

        const url = new URL(value);

        if (url.hostname === "open.spotify.com") {

            const pathParts = url.pathname.split("/");
            const playlistIndex = pathParts.indexOf("playlist");

            if (playlistIndex !== -1 && pathParts[playlistIndex + 1]) {
                return pathParts[playlistIndex + 1];
            }
        }

    } catch {
        // Keine gültige URL
    }

    if (/^[a-zA-Z0-9]{22}$/.test(value)) {
        return value;
    }

    return null;
}


// Entfernt Semikolons und Zeilenumbrüche aus einem Feldwert, damit
// die Spaltenstruktur der TXT-Datei nicht kaputtgeht.
function sanitizeExportField(value) {

    if (value === null || value === undefined) {
        return "";
    }

    return String(value).replace(/[;\r\n]+/g, ",").trim();
}


// Entfernt Zeichen aus einem Playlist-Namen, die in Dateinamen auf
// den meisten Betriebssystemen nicht erlaubt sind.
function sanitizeFileName(name) {

    const cleaned = name.replace(/[\\/:*?"<>|]/g, "_").trim();

    return cleaned || "playlist";
}


function triggerTextFileDownload(fileName, content, mimeType = "text/plain;charset=utf-8") {

    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = fileName;

    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);

    URL.revokeObjectURL(url);
}


// Kernfunktion des Exports, unabhängig von der aufrufenden Karte:
// lädt Playlist-Metadaten, alle Titel (paginiert) und die Genres
// pro einzigartigem Künstler, baut die TXT-Datei und stößt den
// Download an. onStatus(text) liefert Fortschrittstexte,
// onProgress(fraction) einen Wert zwischen 0 und 1 für Progress-Bars.
async function runPlaylistExport(playlistId, { onStatus, onProgress } = {}) {

    const notifyStatus = (text) => { if (onStatus) onStatus(text); };
    const notifyProgress = (fraction) => { if (onProgress) onProgress(fraction); };

    const notifyWaiting = (waitSeconds, attempt, reason) => {
        notifyStatus(buildRateLimitMessage(waitSeconds, reason));
    };

    // ------------------------------------------
    // 1. Playlist-Metadaten laden (für den Dateinamen)
    // ------------------------------------------

    const playlistResponse = await fetchSpotifyApi(
        `https://api.spotify.com/v1/playlists/${playlistId}`,
        { method: "GET" },
        notifyWaiting
    );

    if (!playlistResponse.ok) {
        throw new Error(
            await buildApiErrorMessage(playlistResponse, "Could not load playlist")
        );
    }

    const playlistData = await playlistResponse.json();
    const playlistName = playlistData.name || "playlist";

    // ------------------------------------------
    // 2. Alle Titel paginiert laden
    // ------------------------------------------

    const tracks = [];
    let offset = 0;
    let total = null;

    do {

        const itemsResponse = await fetchSpotifyApi(
            `https://api.spotify.com/v1/playlists/${playlistId}/items?limit=${EXPORT_PAGE_SIZE}&offset=${offset}`,
            { method: "GET" },
            notifyWaiting
        );

        if (!itemsResponse.ok) {
            throw new Error(
                await buildApiErrorMessage(itemsResponse, "Could not load tracks")
            );
        }

        const itemsData = await itemsResponse.json();
        total = itemsData.total ?? total ?? 0;

        for (const item of itemsData.items || []) {

            // Seit der Spotify-API-Umstellung von Februar 2026 heißt
            // das Feld pro Eintrag "item" statt "track" (analog zur
            // Endpunkt-Umbenennung /tracks -> /items). "track" wurde
            // übergangsweise noch mitgeschickt, daher hier beide
            // Varianten abfangen.
            const trackData = item.item ?? item.track;

            if (trackData) {
                tracks.push(trackData);
            }
        }

        offset += EXPORT_PAGE_SIZE;

        // Das Laden der Titel macht die erste Hälfte des Fortschritts
        // aus, der Genre-Abgleich pro Künstler danach die zweite.
        const loadFraction = total > 0 ? Math.min(tracks.length / total, 1) : 1;
        notifyProgress(loadFraction * 0.5);

        notifyStatus(`Loading tracks... (${tracks.length} / ${total ?? "?"})`);

    } while (total !== null && offset < total);

    // ------------------------------------------
    // 3. Genres pro einzigartigem Künstler laden
    // ------------------------------------------

    // Seit Februar 2026 gibt es keinen Batch-Endpunkt für mehrere
    // Künstler mehr ("Get Several Artists" wurde entfernt) - jeder
    // einzigartige Künstler muss einzeln abgefragt werden.
    const uniqueArtistIds = [...new Set(
        tracks.flatMap(track => (track.artists || []).map(artist => artist.id).filter(Boolean))
    )];

    const genresByArtistId = new Map();

    for (let i = 0; i < uniqueArtistIds.length; i++) {

        const artistId = uniqueArtistIds[i];

        // Kleine Pause vor jeder Anfrage außer der ersten: ohne
        // Batch-Endpunkt braucht ein Export mit vielen verschiedenen
        // Künstlern schnell hintereinander viele Einzel-Anfragen -
        // das kann Spotifys Kurzzeit-Rate-Limit auslösen, auch bei
        // überschaubaren Playlists. Der kleine Abstand verteilt die
        // Anfragen etwas und senkt das Risiko dafür spürbar, statt
        // nur reaktiv über Retry-After abzuwarten.
        if (i > 0) {
            await new Promise(resolve => setTimeout(resolve, ARTIST_LOOKUP_DELAY_MS));
        }

        const artistResponse = await fetchSpotifyApi(
            `https://api.spotify.com/v1/artists/${artistId}`,
            { method: "GET" },
            notifyWaiting
        );

        genresByArtistId.set(
            artistId,
            artistResponse.ok ? (await artistResponse.json()).genres || [] : []
        );

        const genreFraction = uniqueArtistIds.length > 0 ?
            (i + 1) / uniqueArtistIds.length :
            1;

        notifyProgress(0.5 + genreFraction * 0.5);

        notifyStatus(`Fetching genres... (${i + 1} / ${uniqueArtistIds.length} artists)`);
    }

    // ------------------------------------------
    // 4. TXT-Datei zusammenbauen und herunterladen
    // ------------------------------------------

    const lines = [EXPORT_COLUMNS.join(";")];

    for (const track of tracks) {

        const artistNames = (track.artists || [])
            .map(artist => artist.name)
            .join(", ");

        const genres = [...new Set(
            (track.artists || []).flatMap(
                artist => genresByArtistId.get(artist.id) || []
            )
        )].join(", ");

        const row = [
            track.uri || "",
            track.name || "",
            track.album?.name || "",
            artistNames,
            track.album?.release_date || "",
            track.duration_ms ?? "",
            track.explicit ? "true" : "false",
            genres,
            track.external_ids?.isrc || "",
            track.album?.images?.[0]?.url || ""
        ].map(sanitizeExportField);

        lines.push(row.join(";"));
    }

    const fileName = `${sanitizeFileName(playlistName)}.txt`;

    triggerTextFileDownload(fileName, lines.join("\n"));

    return { trackCount: tracks.length, fileName };
}


// Lädt nur die Titel einer Playlist (ohne Genre-Abgleich, der ist
// für eine reine Vorschau nicht nötig und würde unnötig verzögern).
async function loadPlaylistTracksList(playlistId, onStatus) {

    const notifyStatus = (text) => { if (onStatus) onStatus(text); };

    const notifyWaiting = (waitSeconds, attempt, reason) => {
        notifyStatus(buildRateLimitMessage(waitSeconds, reason));
    };

    const tracks = [];
    let offset = 0;
    let total = null;

    do {

        const response = await fetchSpotifyApi(
            `https://api.spotify.com/v1/playlists/${playlistId}/items?limit=${EXPORT_PAGE_SIZE}&offset=${offset}`,
            { method: "GET" },
            notifyWaiting
        );

        if (!response.ok) {
            throw new Error(
                await buildApiErrorMessage(response, "Could not load tracks")
            );
        }

        const data = await response.json();
        total = data.total ?? total ?? 0;

        for (const item of data.items || []) {

            // Siehe Kommentar in runPlaylistExport: Feld heißt seit
            // Februar 2026 "item" statt "track".
            const trackData = item.item ?? item.track;

            if (trackData) {
                // added_at wird separat mitgeführt (nicht Teil des
                // eigentlichen Track-Objekts), damit sich die Liste
                // nachträglich nach Hinzufügedatum sortieren lässt.
                tracks.push({ ...trackData, _addedAt: item.added_at || null });
            }
        }

        offset += EXPORT_PAGE_SIZE;

        notifyStatus(`Loading tracks... (${tracks.length} / ${total ?? "?"})`);

    } while (total !== null && offset < total);

    return tracks;
}


// UI-Wrapper für die "Export"-Karte (Playlist per Link/URI/ID).
async function exportPlaylist() {

    const exportButton = document.getElementById("export-playlist-button");

    if (exportButton.disabled) {
        return;
    }

    const input = document.getElementById("export-playlist-input").value;
    const result = document.getElementById("export-result");
    const progressBar = document.getElementById("export-progress");

    const playlistId = extractPlaylistId(input);

    if (!playlistId) {
        result.textContent = "That doesn't look like a playlist link.";
        return;
    }

    exportButton.disabled = true;
    progressBar.hidden = false;
    progressBar.value = 0;
    result.textContent = "Loading playlist...";

    try {

        const { trackCount, fileName } = await runPlaylistExport(playlistId, {
            onStatus: (text) => { result.textContent = text; },
            onProgress: (fraction) => { progressBar.value = Math.round(fraction * 100); }
        });

        result.textContent = `Done. ${trackCount} tracks exported to "${fileName}".`;

    } catch (error) {

        console.error(error);

        result.textContent = error.message || "Export didn't work out.";

        await updateLoginStatus();

    } finally {

        exportButton.disabled = false;
        progressBar.hidden = true;
    }
}


// --------------------------------------------------
// "My Playlists" - alle Playlisten des Nutzers auflisten und
// einzeln exportieren
// --------------------------------------------------

let myPlaylists = [];

// Zeigt ein paar pulsierende Platzhalterzeilen, während die
// Playlist-Liste noch lädt - wirkt weniger nach Stillstand als
// reiner Text allein.
function renderPlaylistSkeleton(count = 3) {

    const listElement = document.getElementById("my-playlists-list");

    listElement.innerHTML = "";

    for (let i = 0; i < count; i++) {

        const placeholder = document.createElement("li");
        placeholder.className = "skeleton-item";

        listElement.appendChild(placeholder);
    }
}


async function loadMyPlaylists() {

    const loadButton = document.getElementById("load-playlists-button");
    const resultElement = document.getElementById("my-playlists-result");

    if (loadButton.disabled) {
        return;
    }

    loadButton.disabled = true;
    resultElement.textContent = "Loading your playlists...";
    myPlaylists = [];
    renderPlaylistSkeleton();

    try {

        const collected = [];
        let url = "https://api.spotify.com/v1/me/playlists?limit=50";

        while (url) {

            const response = await fetchSpotifyApi(
                url,
                { method: "GET" },
                (waitSeconds, attempt, reason) => {
                    resultElement.textContent = buildRateLimitMessage(waitSeconds, reason);
                }
            );

            if (!response.ok) {
                throw new Error(
                    await buildApiErrorMessage(response, "Could not load playlists")
                );
            }

            const data = await response.json();

            for (const item of data.items || []) {

                if (!item) {
                    continue;
                }

                collected.push({
                    id: item.id,
                    name: item.name || "Untitled playlist",
                    trackCount: item.items?.total ?? item.tracks?.total ?? null,
                    status: "idle",
                    selected: false
                });
            }

            url = data.next || null;
        }

        myPlaylists = collected;

        resultElement.textContent = myPlaylists.length === 0 ?
            "No playlists found on this account." :
            "";

    } catch (error) {

        console.error(error);

        resultElement.textContent = error.message || "Could not load your playlists.";

        await updateLoginStatus();

    } finally {

        loadButton.disabled = false;
        renderMyPlaylists();
    }
}


function renderMyPlaylists() {

    const listElement = document.getElementById("my-playlists-list");

    listElement.innerHTML = "";

    for (const entry of myPlaylists) {

        const item = document.createElement("li");
        const stateClass = entry.status === "idle" ? "pending" : entry.status;
        item.className = `file-queue-item file-queue-item--${stateClass}`;

        let statusText = "";
        let progressHtml = "";

        if (entry.status === "idle") {

            statusText = entry.trackCount !== null ? `${entry.trackCount} tracks` : "";

        } else if (entry.status === "creating") {

            statusText = entry.progressText || "exporting...";

            progressHtml = `
                <progress
                    class="file-queue-item__progress"
                    value="${entry.progressPercent ?? 0}"
                    max="100"
                ></progress>
            `;

        } else if (entry.status === "done") {

            statusText = "✅ Exported";

        } else if (entry.status === "error") {

            statusText = `❌ ${entry.errorMessage || "Error"}`;
        }

        // Der Pop-Effekt soll nur beim allerersten Rendern des
        // "done"-Zustands abspielen, nicht bei jedem weiteren
        // Re-Render (z. B. durch eine Checkbox-Änderung woanders).
        const statusJustFinished = entry.status === "done" && !entry.donePopped;

        if (statusJustFinished) {
            entry.donePopped = true;
        }

        const statusClass = statusJustFinished ?
            "file-queue-item__status status-pop" :
            "file-queue-item__status";

        item.innerHTML = `
            <label class="file-queue-item__select-label">
                <input
                    type="checkbox"
                    class="file-queue-item__select"
                    ${entry.selected ? "checked" : ""}
                    ${entry.status === "creating" ? "disabled" : ""}
                    aria-label="Select ${escapeHtml(entry.name)}"
                >
            </label>
            <span class="file-queue-item__name">${escapeHtml(entry.name)}</span>
            <span class="${statusClass}">${escapeHtml(statusText)}</span>
            ${progressHtml}
        `;

        const selectCheckbox = item.querySelector(".file-queue-item__select");

        if (selectCheckbox) {

            selectCheckbox.addEventListener("change", (event) => {
                entry.selected = event.target.checked;
                renderMyPlaylists();
            });
        }

        if (entry.status !== "creating") {

            const viewButton = document.createElement("button");
            viewButton.type = "button";
            viewButton.className = "file-queue-item__action";
            viewButton.textContent = entry.expanded ? "Hide tracks" : "Show tracks";
            viewButton.addEventListener("click", () => togglePlaylistTracks(entry.id));

            item.appendChild(viewButton);

            const exportButton = document.createElement("button");
            exportButton.type = "button";
            exportButton.className = "file-queue-item__action";
            exportButton.textContent = entry.status === "done" ? "Export again" : "Export";
            exportButton.addEventListener("click", () => exportMyPlaylist(entry.id));

            item.appendChild(exportButton);

            const openLink = document.createElement("a");
            openLink.href = `spotify:playlist:${entry.id}`;
            openLink.textContent = "Open in Spotify";
            openLink.className = "file-queue-item__link";

            item.appendChild(openLink);
        }

        if (entry.expanded) {

            const preview = document.createElement("div");
            preview.className = "track-preview";

            if (entry.tracksLoading) {

                preview.textContent = entry.tracksStatus || "Loading tracks...";

            } else if (entry.tracksError) {

                preview.classList.add("track-preview--error");
                preview.textContent = entry.tracksError;

            } else if (entry.tracks) {

                if (entry.tracks.length === 0) {

                    preview.textContent = "This playlist has no tracks.";

                } else {

                    const sortRow = document.createElement("label");
                    sortRow.className = "track-preview-sort";
                    sortRow.textContent = "Sort by ";

                    const sortSelect = document.createElement("select");
                    sortSelect.innerHTML = `
                        <option value="default">Playlist order</option>
                        <option value="added_desc">Date added (newest first)</option>
                        <option value="added_asc">Date added (oldest first)</option>
                    `;
                    sortSelect.value = entry.tracksSortOrder || "default";

                    sortSelect.addEventListener("change", (event) => {
                        entry.tracksSortOrder = event.target.value;
                        renderMyPlaylists();
                    });

                    sortRow.appendChild(sortSelect);
                    preview.appendChild(sortRow);

                    // Sortiert eine Kopie - die ursprüngliche
                    // Ladereihenfolge in entry.tracks bleibt erhalten,
                    // damit zwischen den Sortierungen hin- und
                    // hergewechselt werden kann, ohne neu zu laden.
                    let sortedTracks = entry.tracks;

                    if (entry.tracksSortOrder === "added_desc") {

                        sortedTracks = [...entry.tracks].sort(
                            (a, b) => new Date(b._addedAt || 0) - new Date(a._addedAt || 0)
                        );

                    } else if (entry.tracksSortOrder === "added_asc") {

                        sortedTracks = [...entry.tracks].sort(
                            (a, b) => new Date(a._addedAt || 0) - new Date(b._addedAt || 0)
                        );
                    }

                    const trackList = document.createElement("ol");
                    trackList.className = "track-preview-list";

                    for (const track of sortedTracks) {

                        const trackItem = document.createElement("li");
                        trackItem.className = "track-preview-item";

                        const artistNames = (track.artists || [])
                            .map(artist => artist.name)
                            .join(", ");

                        // Album-Bilder kommen "widest first" - das
                        // letzte Element ist damit die kleinste
                        // verfügbare Version, ideal als Thumbnail.
                        const coverImages = track.album?.images || [];
                        const thumbnailUrl = coverImages[coverImages.length - 1]?.url;

                        if (thumbnailUrl) {

                            const cover = document.createElement("img");
                            cover.src = thumbnailUrl;
                            cover.alt = "";
                            cover.className = "track-preview-cover";

                            trackItem.appendChild(cover);
                        }

                        const label = document.createElement("span");
                        label.textContent = artistNames ?
                            `${track.name || "Unknown track"} — ${artistNames}` :
                            (track.name || "Unknown track");

                        trackItem.appendChild(label);

                        if (track.uri) {

                            const openTrackLink = document.createElement("a");
                            openTrackLink.href = track.uri;
                            openTrackLink.className = "track-preview-open";
                            openTrackLink.setAttribute(
                                "aria-label",
                                `Open "${track.name || "track"}" in Spotify`
                            );
                            openTrackLink.innerHTML = `
                                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>
                                    <path d="M15 3h6v6"></path>
                                    <path d="M10 14L21 3"></path>
                                </svg>
                            `;

                            trackItem.appendChild(openTrackLink);
                        }

                        trackList.appendChild(trackItem);
                    }

                    preview.appendChild(trackList);
                }
            }

            item.appendChild(preview);
        }

        listElement.appendChild(item);
    }

    updatePlaylistSelectionControls();
}


// Synchronisiert den "Select all"-Schalter (inkl. unbestimmtem
// Zustand, wenn nur ein Teil ausgewählt ist) und den
// "Export selected"-Button mit dem aktuellen Auswahlstatus.
function updatePlaylistSelectionControls() {

    const selectAllCheckbox = document.getElementById("select-all-playlists-toggle");
    const exportSelectedButton = document.getElementById("export-selected-playlists-button");

    if (!selectAllCheckbox || !exportSelectedButton) {
        return;
    }

    const selectableEntries = myPlaylists.filter(entry => entry.status !== "creating");
    const selectedEntries = myPlaylists.filter(entry => entry.selected);

    selectAllCheckbox.checked =
        selectableEntries.length > 0 &&
        selectedEntries.length === selectableEntries.length;

    selectAllCheckbox.indeterminate =
        selectedEntries.length > 0 &&
        selectedEntries.length < selectableEntries.length;

    exportSelectedButton.hidden = myPlaylists.length === 0;

    exportSelectedButton.textContent = selectedEntries.length > 0 ?
        `Export selected (${selectedEntries.length})` :
        "Export selected";

    exportSelectedButton.disabled =
        isExportingSelectedPlaylists ||
        selectedEntries.length === 0;
}


// Markiert beim Klick auf "Select all" alle (noch nicht laufenden)
// Playlisten als ausgewählt bzw. hebt die Auswahl wieder auf.
function toggleSelectAllPlaylists(checked) {

    myPlaylists.forEach(entry => {
        if (entry.status !== "creating") {
            entry.selected = checked;
        }
    });

    renderMyPlaylists();
}


// Exportiert alle aktuell ausgewählten Playlisten nacheinander
// (verhindert per Flag ein doppeltes Anstoßen während der Export
// bereits läuft).
let isExportingSelectedPlaylists = false;

async function exportSelectedPlaylists() {

    if (isExportingSelectedPlaylists) {
        return;
    }

    const selectedIds = myPlaylists
        .filter(entry => entry.selected && entry.status !== "creating")
        .map(entry => entry.id);

    if (selectedIds.length === 0) {
        return;
    }

    isExportingSelectedPlaylists = true;
    renderMyPlaylists();

    for (const playlistId of selectedIds) {
        await exportMyPlaylist(playlistId);
    }

    isExportingSelectedPlaylists = false;
    renderMyPlaylists();
}


// Klappt die Titel-Vorschau einer Playlist auf/zu und lädt die
// Titel beim ersten Öffnen nach (danach zwischengespeichert im
// entry, kein erneuter Request beim nochmaligen Auf-/Zuklappen).
async function togglePlaylistTracks(playlistId) {

    const entry = myPlaylists.find(playlist => playlist.id === playlistId);

    if (!entry) {
        return;
    }

    entry.expanded = !entry.expanded;

    if (entry.expanded && !entry.tracks && !entry.tracksLoading) {

        entry.tracksLoading = true;
        entry.tracksError = null;
        renderMyPlaylists();

        try {

            entry.tracks = await loadPlaylistTracksList(playlistId, (text) => {
                entry.tracksStatus = text;
                renderMyPlaylists();
            });

        } catch (error) {

            console.error(`Tracks for the playlist "${entry.name}" could not be loaded:`, error);

            entry.tracksError = error.message || "Could not load tracks.";

            if (error.message?.includes("Session expired") ||
                error.message?.includes("Not connected")) {

                await updateLoginStatus();
            }

        } finally {

            entry.tracksLoading = false;
        }
    }

    renderMyPlaylists();
}


async function exportMyPlaylist(playlistId) {

    const entry = myPlaylists.find(playlist => playlist.id === playlistId);

    if (!entry || entry.status === "creating") {
        return;
    }

    entry.status = "creating";
    entry.progressText = "exporting...";
    entry.progressPercent = 0;
    entry.donePopped = false;
    renderMyPlaylists();

    try {

        await runPlaylistExport(playlistId, {
            onStatus: (text) => {
                entry.progressText = text;
                renderMyPlaylists();
            },
            onProgress: (fraction) => {
                entry.progressPercent = Math.round(fraction * 100);
                renderMyPlaylists();
            }
        });

        entry.status = "done";
        entry.errorMessage = null;

        pulseCard(document.getElementById("my-playlists-list")?.closest(".card"));

    } catch (error) {

        console.error(`Export for Playlist "${entry.name}" failed:`, error);

        entry.status = "error";
        entry.errorMessage = error.message || "Unknown error";

        if (error.message?.includes("Session expired") ||
            error.message?.includes("Not connected")) {

            await updateLoginStatus();
        }
    }

    renderMyPlaylists();
}


// Escaped Sonderzeichen, bevor ein Wert in ein innerHTML-Template
// eingesetzt wird. Ohne das könnte z. B. eine .txt-Datei mit einem
// bösartigen Dateinamen (z. B. enthält "<img onerror=...>") Code im
// Kontext dieser Seite ausführen und so an die in sessionStorage
// gespeicherten Spotify-Tokens gelangen.
function escapeHtml(value) {

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}


// --------------------------------------------------
// Hilfsfunktion: Card kurz grün aufleuchten lassen
// --------------------------------------------------

function pulseCard(cardElement) {

    if (!cardElement) {
        return;
    }

    cardElement.classList.remove("card--success-pulse");

    // Erzwingt einen Reflow, damit die Animation auch dann neu
    // startet, wenn die Klasse kurz zuvor schon einmal gesetzt war.
    void cardElement.offsetWidth;

    cardElement.classList.add("card--success-pulse");

    setTimeout(
        () => cardElement.classList.remove("card--success-pulse"),
        SUCCESS_PULSE_DURATION_MS
    );
}


// --------------------------------------------------
// Hilfsfunktion: Fetch mit Timeout
// --------------------------------------------------

async function fetchWithTimeout(url, options = {}) {

    const controller = new AbortController();

    const timeoutId = setTimeout(
        () => controller.abort(),
        FETCH_TIMEOUT_MS
    );

    try {

        return await fetch(url, { ...options, signal: controller.signal });

    } catch (error) {

        if (error.name === "AbortError") {
            throw new Error("Timeout: Spotify didn't respond in time.");
        }

        throw error;

    } finally {

        clearTimeout(timeoutId);
    }
}


// --------------------------------------------------
// Hilfsfunktion: Rate Limits
// --------------------------------------------------

// Baut die "Spotify bremst"-Meldung einheitlich zusammen, inklusive
// des optionalen Grunds aus dem 429-Antwort-Body (z. B.
// "QUOTA_EXCEEDED"), falls vorhanden.
function buildRateLimitMessage(waitSeconds, reason) {

    const reasonSuffix = reason ? ` (${reason})` : "";

    return `Spotify's hitting the brakes${reasonSuffix} – waiting ${waitSeconds}s...`;
}


// Wird geworfen, wenn Warten keinen Sinn mehr macht (Quota
// aufgebraucht, sehr lange Wartezeit oder zu viele Wiederholungen).
// Trägt die von Spotify genannte Wartezeit und den Grund mit.
class RateLimitAbortError extends Error {

    constructor(message, waitSeconds, reason) {
        super(message);
        this.name = "RateLimitAbortError";
        this.waitSeconds = waitSeconds;
        this.reason = reason;
    }
}

// Ab dieser Retry-After-Zeit wird nicht mehr automatisch gewartet.
const MAX_AUTO_WAIT_SECONDS = 120;


// Formatiert Sekunden lesbar (z. B. "3 h 20 min").
function formatWaitTime(seconds) {

    if (seconds < 90) {
        return `${seconds} s`;
    }

    const minutes = Math.round(seconds / 60);

    if (minutes < 90) {
        return `${minutes} min`;
    }

    const hours = Math.floor(minutes / 60);
    const restMinutes = minutes % 60;

    return restMinutes ? `${hours} h ${restMinutes} min` : `${hours} h`;
}


async function fetchWithRateLimitRetry(url, options, onWaiting) {

    let attempt = 0;
    let backoffSeconds = 1;

    while (true) {

        const response = await fetchWithTimeout(url, options);

        if (response.status !== 429) {
            return response;
        }

        attempt += 1;

        const retryAfterHeader = response.headers.get("Retry-After");

        const waitSeconds = retryAfterHeader ?
            (parseInt(retryAfterHeader, 10) || 1) :
            backoffSeconds;

        if (!retryAfterHeader) {
            backoffSeconds = Math.min(backoffSeconds * 2, 30);
        }

        // Der 429-Antwort-Body enthält seit einiger Zeit ein
        // "reason"-Feld (z. B. "QUOTA_EXCEEDED"), das erklärt,
        // warum genau gebremst wird - nicht nur, wie lange. Diese
        // Antwort wird sonst nirgendwo mehr gebraucht (wir werfen
        // sie weg und versuchen es erneut), daher kann der Body
        // hier gefahrlos gelesen werden.
        let reason = null;

        try {
            const errorData = await response.json();
            reason = errorData?.error?.reason || null;
        } catch {
            // Body war kein JSON oder leer - ohne Grund weitermachen.
        }

        // Quota aufgebraucht oder sehr lange Sperre: Spotify rät von
        // automatischen Wiederholungen ab - sofort abbrechen und die
        // Wartezeit melden, statt die Sperre durch Anfragen zu verlängern.
        if (reason === "QUOTA_EXCEEDED" || waitSeconds > MAX_AUTO_WAIT_SECONDS) {

            throw new RateLimitAbortError(
                `Spotify's quota is used up${reason ? ` (${reason})` : ""}. ` +
                `Try again in about ${formatWaitTime(waitSeconds)}.`,
                waitSeconds,
                reason
            );
        }

        if (attempt > MAX_RATE_LIMIT_RETRIES) {

            throw new RateLimitAbortError(
                "Spotify keeps rate-limiting us. Wait a few minutes and try again.",
                waitSeconds,
                reason
            );
        }

        if (onWaiting) {
            onWaiting(waitSeconds, attempt, reason);
        }

        await new Promise(resolve => setTimeout(resolve, waitSeconds * 1000));
    }
}


// --------------------------------------------------
// Hilfsfunktion: Authentifizierte Spotify-API-Aufrufe
// --------------------------------------------------

async function fetchSpotifyApi(url, options, onWaiting) {

    const accessToken = await getValidAccessToken();

    if (!accessToken) {
        throw new Error("Not connected. Log in first.");
    }

    const buildOptions = (token) => ({
        ...options,
        headers: {
            ...(options?.headers || {}),
            Authorization: `Bearer ${token}`
        }
    });

    let response = await fetchWithRateLimitRetry(
        url,
        buildOptions(accessToken),
        onWaiting
    );

    if (response.status === 401) {

        const refreshedToken = await refreshAccessToken();

        if (!refreshedToken) {
            clearAllAuthData();
            throw new Error("Session expired. Reconnect.");
        }

        response = await fetchWithRateLimitRetry(
            url,
            buildOptions(refreshedToken),
            onWaiting
        );
    }

    return response;
}


async function buildApiErrorMessage(response, fallbackMessage) {

    try {

        const data = await response.json();
        const detail = data?.error?.message;

        if (detail) {
            return `${fallbackMessage} (${response.status}: ${detail})`;
        }

    } catch {
        // Body war kein JSON oder leer - Fallback verwenden.
    }

    return `${fallbackMessage} (${response.status})`;
}


// --------------------------------------------------
// Titel-Eingabe lokal prüfen (ohne Spotify-Anfrage)
// --------------------------------------------------

function validateTracks() {

    const input = document.getElementById("track-input").value;
    const result = document.getElementById("validation-result");

    if (input.trim() === "") {
        result.textContent = "Nothing in here yet.";
        return;
    }

    const { trackIds, invalidEntries, duplicateCount } = parseTrackLines(input);

    let message = `${trackIds.length + duplicateCount} tracks found.`;

    if (duplicateCount > 0) {
        message += ` ${duplicateCount} of them duplicates.`;
    }

    if (invalidEntries.length > 0) {
        message += ` ${invalidEntries.length} line(s) invalid – not a Spotify ID, URI, or URL.`;
    }

    message += " Whether the tracks actually exist on Spotify shows up when you create the playlist.";

    result.textContent = message;
}


// --------------------------------------------------
// Kernfunktion: Eine Playlist aus Track-IDs erstellen
// --------------------------------------------------

// onStatus(text, fraction) wird für Fortschritts-/Wartemeldungen
// aufgerufen. "fraction" ist eine Zahl zwischen 0 und 1 (Fortschritt
// beim Hinzufügen der Titel) oder null, wenn sich der Fortschritt
// durch diesen Zwischenschritt nicht ändert (z. B. während einer
// Rate-Limit-Wartezeit) - der Aufrufer soll den zuletzt bekannten
// Fortschrittswert dann einfach unverändert lassen.
async function createPlaylistFromTracks(playlistName, trackIds, isPublic, onStatus) {

    const notify = (text, fraction = null) => {
        if (onStatus) onStatus(text, fraction);
    };

    // ------------------------------------------
    // 1. Playlist erstellen
    // ------------------------------------------

    notify(`"${playlistName}" is coming together... (0 / ${trackIds.length})`, 0);

    const playlistResponse = await fetchSpotifyApi(
        "https://api.spotify.com/v1/me/playlists",
        {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                name: playlistName,
                public: isPublic,
                collaborative: false,
                description: "Created with the Spotify Playlist Generator"
            })
        },
        (waitSeconds, attempt, reason) => notify(buildRateLimitMessage(waitSeconds, reason))
    );

    if (!playlistResponse.ok) {

        const baseMessage = await buildApiErrorMessage(playlistResponse, "Playlist didn't go through");

        // 403 beim Erstellen einer Playlist bedeutet so gut wie immer,
        // dass das aktuell verbundene Spotify-Konto nicht in der
        // Nutzerliste der App im Spotify Developer Dashboard steht
        // (Development Mode erlaubt nur freigeschaltete Konten) - nicht
        // ein Fehler in dieser App.
        if (playlistResponse.status === 403) {
            throw new Error(
                `${baseMessage} — this Spotify account may not be added to the app's allowed users in the Spotify Developer Dashboard (Settings → User Management).`
            );
        }

        throw new Error(baseMessage);
    }

    const playlist = await playlistResponse.json();

    // ------------------------------------------
    // 2. Titel zur Playlist hinzufügen
    // ------------------------------------------

    const trackUris = trackIds.map(id => `spotify:track:${id}`);

    let addedCount = 0;

    for (let i = 0; i < trackUris.length; i += ADD_TRACKS_BATCH_SIZE) {

        const batch = trackUris.slice(i, i + ADD_TRACKS_BATCH_SIZE);

        const tracksResponse = await fetchSpotifyApi(
            `https://api.spotify.com/v1/playlists/${playlist.id}/items`,
            {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ uris: batch })
            },
            (waitSeconds, attempt, reason) => notify(buildRateLimitMessage(waitSeconds, reason))
        );

        if (!tracksResponse.ok) {
            throw new Error(
                await buildApiErrorMessage(tracksResponse, "Tracks wouldn't go in")
            );
        }

        addedCount += batch.length;

        const fraction = trackUris.length > 0 ? addedCount / trackUris.length : 1;

        notify(`"${playlistName}" is coming together... (${addedCount} / ${trackUris.length})`, fraction);
    }

    // ------------------------------------------
    // 3. Tatsächliche Titelanzahl prüfen
    // ------------------------------------------

    let actualTrackCount = null;

    const playlistDetailsResponse = await fetchSpotifyApi(
        `https://api.spotify.com/v1/playlists/${playlist.id}`,
        { method: "GET" },
        (waitSeconds, attempt, reason) => notify(buildRateLimitMessage(waitSeconds, reason))
    );

    if (playlistDetailsResponse.ok) {

        const playlistDetails = await playlistDetailsResponse.json();

        actualTrackCount =
            playlistDetails.items?.total ??
            playlistDetails.tracks?.total ??
            null;
    }

    return {
        playlist,
        requestedCount: trackIds.length,
        actualTrackCount
    };
}


// --------------------------------------------------
// Manuelle Playlist-Erstellung (Textfeld)
// --------------------------------------------------

async function createPlaylist() {

    const createButton = document.getElementById("create-playlist-button");

    if (createButton.disabled) {
        return;
    }

    const playlistName = document.getElementById("playlist-name").value.trim();
    const isPublic = document.getElementById("playlist-public-toggle").checked;
    const input = document.getElementById("track-input").value;
    const result = document.getElementById("playlist-result");
    const progressBar = document.getElementById("playlist-progress");

    if (!playlistName) {
        result.textContent = "Give it a name first.";
        return;
    }

    if (playlistName.length > MAX_PLAYLIST_NAME_LENGTH) {
        result.textContent =
            `Too long. Max ${MAX_PLAYLIST_NAME_LENGTH} characters.`;
        return;
    }

    const { trackIds } = parseTrackLines(input);

    if (trackIds.length === 0) {
        result.textContent = "No valid tracks found.";
        return;
    }

    createButton.disabled = true;
    progressBar.hidden = false;
    progressBar.value = 0;

    try {

        const { playlist, requestedCount, actualTrackCount } =
            await createPlaylistFromTracks(
                playlistName,
                trackIds,
                isPublic,
                (text, fraction) => {
                    result.textContent = text;
                    if (fraction !== null && fraction !== undefined) {
                        progressBar.value = Math.round(fraction * 100);
                    }
                }
            );

        result.innerHTML = buildPlaylistResultHtml(playlist, requestedCount, actualTrackCount);

        pulseCard(result.closest(".card"));

    } catch (error) {

        console.error(error);

        result.textContent =
            error.message || "Playlist didn't come together.";

        await updateLoginStatus();

    } finally {

        createButton.disabled = false;
        progressBar.hidden = true;
    }
}


function buildPlaylistResultHtml(playlist, requestedCount, actualTrackCount) {

    const countMatches = actualTrackCount === requestedCount;

    let statusHtml;

    if (actualTrackCount === null) {

        statusHtml = `
            <p>
                ${requestedCount} tracks sent. Couldn't fetch the actual
                count – better check Spotify yourself.
            </p>
        `;

    } else if (countMatches) {

        statusHtml = `
            <p>
                All ${actualTrackCount} tracks are in.
            </p>
        `;

    } else {

        const missingCount = requestedCount - actualTrackCount;

        statusHtml = `
            <p>
                ${actualTrackCount} of ${requestedCount} tracks are in.
                ${missingCount} missing – usually because the track ID
                doesn't exist on Spotify (anymore).
            </p>
        `;
    }

    return `
        <p>
            <strong>"${escapeHtml(playlist.name)}" is live.</strong>
        </p>

        ${statusHtml}

        <p>
            <a href="${escapeHtml(playlist.uri)}">
                Open in Spotify
            </a>
        </p>
    `;
}


// --------------------------------------------------
// Playlist-Erstellung aus TXT-Dateien (Drag & Drop)
// --------------------------------------------------

let fileQueue = [];

// Merkt sich, welche Queue-Einträge bereits einmal gerendert wurden,
// damit die Enter-Animation nur bei neu hinzugefügten Dateien läuft
// und nicht bei jedem Fortschritts-Update erneut abspielt.
let renderedFileIds = new Set();

function generateQueueId() {
    return (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`);
}


function derivePlaylistNameFromFileName(fileName) {

    const withoutExtension = fileName.replace(/\.txt$/i, "").trim();
    const fallbackName = withoutExtension || "Playlist";

    return fallbackName.length > MAX_PLAYLIST_NAME_LENGTH ?
        fallbackName.slice(0, MAX_PLAYLIST_NAME_LENGTH) :
        fallbackName;
}


async function addFilesToQueue(fileList) {

    const files = Array.from(fileList);

    const txtFiles = files.filter(
        file => file.name.toLowerCase().endsWith(".txt")
    );

    const skippedCount = files.length - txtFiles.length;

    for (const file of txtFiles) {

        let content = "";

        try {
            content = await file.text();
        } catch (error) {
            console.error(`The file "${file.name}" could not be read:`, error);
            continue;
        }

        const { trackIds, invalidEntries } = parseTrackLines(content);

        fileQueue.push({
            id: generateQueueId(),
            fileName: file.name,
            playlistName: derivePlaylistNameFromFileName(file.name),
            trackIds,
            invalidCount: invalidEntries.length,
            status: "pending", // pending | creating | done | error
            progressPercent: 0
        });
    }

    renderFileQueue(skippedCount);
}


function removeFileFromQueue(id) {

    fileQueue = fileQueue.filter(entry => entry.id !== id);
    renderFileQueue();
}


// Leert die komplette Warteschlange (unabhängig vom Status der
// einzelnen Einträge). Bereits erstellte Playlists bei Spotify sind
// davon nicht betroffen - es wird nur die lokale Anzeige geleert.
function clearFileQueue() {

    fileQueue = [];
    renderedFileIds = new Set();
    renderFileQueue();
}


function renderFileQueue(skippedCount = 0) {

    const listElement = document.getElementById("file-queue-list");
    const createFilesButton = document.getElementById("create-playlists-from-files-button");
    const clearButton = document.getElementById("clear-file-queue-button");
    const emptyState = document.getElementById("file-queue-empty");

    listElement.innerHTML = "";

    for (const entry of fileQueue) {

        const item = document.createElement("li");
        item.className = `file-queue-item file-queue-item--${entry.status}`;

        if (!renderedFileIds.has(entry.id)) {
            item.classList.add("file-queue-item--enter");
        }

        let statusText;
        let progressHtml = "";

        if (entry.status === "pending") {

            statusText = `${entry.trackIds.length} tracks in` +
                (entry.invalidCount > 0 ? `, ${entry.invalidCount} out` : "");

        } else if (entry.status === "creating") {

            statusText = entry.progressText || "running...";

            progressHtml = `
                <progress
                    class="file-queue-item__progress"
                    value="${entry.progressPercent ?? 0}"
                    max="100"
                ></progress>
            `;

        } else if (entry.status === "done") {

            statusText = "✅ Done";

        } else {

            statusText = `❌ ${entry.errorMessage || "Error"}`;
        }

        const statusJustFinished = entry.status === "done" && !entry.donePopped;

        if (statusJustFinished) {
            entry.donePopped = true;
        }

        const statusClass = statusJustFinished ?
            "file-queue-item__status status-pop" :
            "file-queue-item__status";

        item.innerHTML = `
            <span class="file-queue-item__name">
                ${escapeHtml(entry.fileName)} → <strong>${escapeHtml(entry.playlistName)}</strong>
            </span>
            <span class="${statusClass}">${escapeHtml(statusText)}</span>
            ${progressHtml}
        `;

        if (entry.status === "pending") {

            const removeButton = document.createElement("button");
            removeButton.type = "button";
            removeButton.className = "file-queue-item__remove";
            removeButton.setAttribute("aria-label", `Remove ${entry.fileName} from the queue`);
            removeButton.title = "Remove";

            removeButton.innerHTML = `
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M3 6h18"></path>
                    <path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                    <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path>
                </svg>
            `;

            removeButton.addEventListener("click", () => removeFileFromQueue(entry.id));

            item.appendChild(removeButton);
        }

        if (entry.status === "done" && entry.playlistUrl) {

            const link = document.createElement("a");
            link.href = entry.playlistUrl;
            link.textContent = "Open in Spotify";
            link.className = "file-queue-item__link";

            item.appendChild(link);
        }

        listElement.appendChild(item);
    }

    renderedFileIds = new Set(fileQueue.map(entry => entry.id));

    const hasPendingFiles = fileQueue.some(entry => entry.status === "pending");
    createFilesButton.hidden = !hasPendingFiles;

    clearButton.hidden = fileQueue.length === 0;
    emptyState.hidden = fileQueue.length > 0;

    const resultsElement = document.getElementById("file-playlist-results");

    if (skippedCount > 0) {
        resultsElement.textContent =
            `${skippedCount} file(s) skipped – only .txt counts.`;
    } else if (fileQueue.length === 0) {
        resultsElement.textContent = "";
    }
}


async function createPlaylistsFromFiles() {

    const createFilesButton = document.getElementById("create-playlists-from-files-button");
    const clearButton = document.getElementById("clear-file-queue-button");
    const isPublic = document.getElementById("files-public-toggle").checked;
    const filesCard = document.getElementById("file-drop-zone").closest(".card");

    if (createFilesButton.disabled) {
        return;
    }

    createFilesButton.disabled = true;
    clearButton.disabled = true;

    const pendingEntries = fileQueue.filter(entry => entry.status === "pending");

    for (const entry of pendingEntries) {

        if (entry.trackIds.length === 0) {

            entry.status = "error";
            entry.errorMessage = "No valid tracks in this file.";
            renderFileQueue();
            continue;
        }

        entry.status = "creating";
        entry.progressText = "running...";
        entry.progressPercent = 0;
        renderFileQueue();

        try {

            const { playlist, requestedCount, actualTrackCount } =
                await createPlaylistFromTracks(
                    entry.playlistName,
                    entry.trackIds,
                    isPublic,
                    (text, fraction) => {
                        entry.progressText = text;
                        if (fraction !== null && fraction !== undefined) {
                            entry.progressPercent = Math.round(fraction * 100);
                        }
                        renderFileQueue();
                    }
                );

            entry.status = "done";
            entry.playlistUrl = playlist.uri;
            entry.actualTrackCount = actualTrackCount;
            entry.requestedCount = requestedCount;

            pulseCard(filesCard);

        } catch (error) {

            console.error(`Playlist für Datei "${entry.fileName}" fehlgeschlagen:`, error);

            entry.status = "error";
            entry.errorMessage = error.message || "Unknown error";

            if (error.message?.includes("Session expired") ||
                error.message?.includes("Not connected")) {

                await updateLoginStatus();
                renderFileQueue();
                break;
            }
        }

        renderFileQueue();
    }

    createFilesButton.disabled = false;
    clearButton.disabled = false;
}


// --------------------------------------------------
// Drag & Drop einrichten
// --------------------------------------------------

function setupFileDropZone() {

    const dropZone = document.getElementById("file-drop-zone");
    const fileInput = document.getElementById("file-input");

    if (!dropZone || !fileInput) {
        console.warn("No drop zone elements were found in the HTML – file upload is disabled.");
        return;
    }

    // Klick auf die Drop-Zone öffnet den normalen Datei-Dialog
    // (Fallback für alle, die nicht per Drag & Drop arbeiten wollen
    // oder können, z. B. Tastaturnutzung oder mobile Geräte).
    dropZone.addEventListener("click", () => fileInput.click());

    dropZone.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            fileInput.click();
        }
    });

    fileInput.addEventListener("change", async (event) => {
        await addFilesToQueue(event.target.files);
        fileInput.value = ""; // erlaubt erneutes Auswählen derselben Datei
    });

    ["dragenter", "dragover"].forEach(eventName => {
        dropZone.addEventListener(eventName, (event) => {
            event.preventDefault();
            event.stopPropagation();
            dropZone.classList.add("drop-zone--active");
        });
    });

    ["dragleave", "drop"].forEach(eventName => {
        dropZone.addEventListener(eventName, (event) => {
            event.preventDefault();
            event.stopPropagation();
            dropZone.classList.remove("drop-zone--active");
        });
    });

    dropZone.addEventListener("drop", async (event) => {

        const droppedFiles = event.dataTransfer?.files;

        if (droppedFiles && droppedFiles.length > 0) {
            await addFilesToQueue(droppedFiles);
        }
    });
}


// --------------------------------------------------
// Playback State des angemeldeten Nutzers (GET /me/player)
// --------------------------------------------------

// Intervall für das optionale automatische Aktualisieren. Bewusst
// nicht zu kurz, weil die API-Quota knapp bemessen ist.
const PLAYBACK_AUTO_REFRESH_MS = 15000;

let playbackAutoTimer = null;
let playbackRequestRunning = false;


function formatDuration(ms) {

    const totalSeconds = Math.max(0, Math.floor((ms || 0) / 1000));
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = String(totalSeconds % 60).padStart(2, "0");

    return `${minutes}:${seconds}`;
}


function stopPlaybackAutoRefresh() {

    if (playbackAutoTimer) {
        clearInterval(playbackAutoTimer);
        playbackAutoTimer = null;
    }

    const toggle = document.getElementById("playback-auto-toggle");

    if (toggle) {
        toggle.checked = false;
    }
}


function setPlaybackSectionVisible(visible) {

    const section = document.getElementById("playback-section");

    if (!section) {
        return;
    }

    section.hidden = !visible;

    if (!visible) {
        stopPlaybackAutoRefresh();
    }
}


function buildPlaybackHtml(state) {

    const item = state.item;
    const device = state.device;

    const lines = [];

    if (state.currently_playing_type === "ad") {

        lines.push(`<p class="playback-title">An ad is playing.</p>`);

    } else if (item) {

        const isEpisode = item.type === "episode";

        const subtitle = isEpisode ?
            (item.show?.name || "") :
            (item.artists || []).map(artist => artist.name).join(", ");

        const covers = (isEpisode ? item.images : item.album?.images) || [];
        const coverUrl = covers[0]?.url;

        const cover = coverUrl ?
            `<img class="playback-cover" src="${escapeHtml(coverUrl)}" alt="">` : "";

        const openLink = item.uri ? `
            <a class="track-preview-open" href="${escapeHtml(item.uri)}"
               aria-label="Open &quot;${escapeHtml(item.name || "item")}&quot; in Spotify">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>
                    <path d="M15 3h6v6"></path>
                    <path d="M10 14L21 3"></path>
                </svg>
            </a>` : "";

        const progress = item.duration_ms ?
            Math.min(100, Math.round(((state.progress_ms || 0) / item.duration_ms) * 100)) : 0;

        lines.push(`
            <div class="playback-main">
                ${cover}
                <div class="playback-text">
                    <p class="playback-title">${escapeHtml(item.name || "Unknown")} ${openLink}</p>
                    <p class="playback-sub">${escapeHtml(subtitle)}</p>
                    ${!isEpisode && item.album?.name ?
                        `<p class="playback-sub">${escapeHtml(item.album.name)}</p>` : ""}
                </div>
            </div>
            <progress class="playback-progress" value="${progress}" max="100"></progress>
            <p class="playback-sub">
                ${state.is_playing ? "Playing" : "Paused"} ·
                ${escapeHtml(formatDuration(state.progress_ms))} / ${escapeHtml(formatDuration(item.duration_ms))}
            </p>
        `);

    } else {

        lines.push(`<p class="playback-title">${state.is_playing ? "Playing" : "Paused"}</p>`);
    }

    const details = [];

    if (device) {

        const volume = typeof device.volume_percent === "number" ?
            ` · ${device.volume_percent}%` : "";

        details.push(`Device: ${escapeHtml(device.name || "Unknown")} (${escapeHtml(device.type || "?")})${volume}`);
    }

    details.push(`Shuffle: ${state.shuffle_state ? "on" : "off"}`);
    details.push(`Repeat: ${escapeHtml(state.repeat_state || "off")}`);

    if (state.context?.type) {
        details.push(`Source: ${escapeHtml(state.context.type)}`);
    }

    lines.push(`<p class="playback-details">${details.join("<br>")}</p>`);

    return lines.join("");
}


async function refreshPlaybackState() {

    const result = document.getElementById("playback-result");
    const button = document.getElementById("playback-refresh-button");

    if (!result || playbackRequestRunning) {
        return;
    }

    playbackRequestRunning = true;

    if (button) {
        button.disabled = true;
    }

    try {

        const response = await fetchSpotifyApi(
            "https://api.spotify.com/v1/me/player?additional_types=track,episode",
            undefined,
            (seconds, attempt, reason) => {
                result.textContent = buildRateLimitMessage(seconds, reason);
            }
        );

        // 204: Es gibt aktuell kein aktives Wiedergabegerät.
        if (response.status === 204) {

            result.textContent = "Nothing playing right now. Start a track in any Spotify app and refresh.";
            return;
        }

        // 403: Token hat den Scope "user-read-playback-state" noch nicht
        // (Login stammt aus der Zeit davor) oder der Account ist nicht
        // freigeschaltet.
        if (response.status === 403) {

            result.textContent =
                "No permission for playback info. Disconnect and connect again to grant it.";
            stopPlaybackAutoRefresh();
            return;
        }

        if (!response.ok) {
            throw new Error(await buildApiErrorMessage(response, "Couldn't load the playback state"));
        }

        const state = await response.json();

        result.innerHTML = buildPlaybackHtml(state);

    } catch (error) {

        console.error(error);

        result.textContent = error.message || "Playback state didn't load.";
        stopPlaybackAutoRefresh();

    } finally {

        playbackRequestRunning = false;

        if (button) {
            button.disabled = false;
        }
    }
}


function togglePlaybackAutoRefresh(enabled) {

    if (playbackAutoTimer) {
        clearInterval(playbackAutoTimer);
        playbackAutoTimer = null;
    }

    if (!enabled) {
        return;
    }

    refreshPlaybackState();

    playbackAutoTimer = setInterval(() => {

        // Im Hintergrund-Tab keine Quota verbrauchen.
        if (!document.hidden) {
            refreshPlaybackState();
        }

    }, PLAYBACK_AUTO_REFRESH_MS);
}


// --------------------------------------------------
// Clean Finder - Clean-Version bzw. Version ohne
// Explicit-Kennzeichnung zu einem Titel suchen
// --------------------------------------------------

// Spotify hat das Search-Limit 2026 auf max. 10 gesenkt.
const CLEAN_SEARCH_LIMIT = 10;

// Pause zwischen zwei Titeln im Batch, damit das Rate Limit
// nicht unnötig getriggert wird.
const CLEAN_BATCH_DELAY_MS = 150;

// Maximal erlaubter Längenunterschied (ms) zwischen Original und
// Clean-Version; alles darüber gilt eher als anderer Mix/Remix.
const CLEAN_MAX_DURATION_DIFF_MS = 15000;

// Spaltenreihenfolge der CSV-Ausgabe.
const CLEAN_CSV_COLUMNS = [
    "Original URI",
    "Original Name",
    "Original Artist(s)",
    "Original Explicit",
    "Status",
    "Match Type",
    "Clean URI",
    "Clean Name",
    "Clean Artist(s)",
    "Clean Album",
    "Clean Duration (ms)"
];

let cleanBatchTrackIds = [];
let cleanBatchFileName = "";
let cleanBatchRunning = false;
let cleanBatchCancelRequested = false;


// Normalisiert einen Titel für den Vergleich: Kleinschreibung,
// ohne Akzente, ohne Zusätze wie "(Clean)", "- Radio Edit" oder
// "(feat. ...)" und ohne Sonderzeichen.
function normalizeTrackTitle(title) {

    return String(title || "")
        .toLowerCase()
        .normalize("NFD")
        .replace(/[̀-ͯ]/g, "")
        .replace(/[(\[][^)\]]*(clean|explicit|edited|censored|radio edit|album version|feat\.?|ft\.?|with)[^)\]]*[)\]]/g, " ")
        .replace(/\s-\s.*(clean|explicit|edited|censored|radio edit|album version|feat\.?|ft\.?).*$/g, " ")
        .replace(/[^a-z0-9]+/g, " ")
        .trim();
}


function normalizeArtistName(name) {

    return String(name || "")
        .toLowerCase()
        .normalize("NFD")
        .replace(/[̀-ͯ]/g, "")
        .replace(/[^a-z0-9]+/g, " ")
        .trim();
}


function hasCleanTag(title) {
    return /\b(clean|edited|censored|radio edit)\b/i.test(title || "");
}


function formatTrackArtists(track) {

    return (track.artists || []).map(artist => artist.name).join(", ");
}


// Wählt aus den Suchtreffern die beste Clean-Alternative zu
// "original". Voraussetzungen: nicht explicit, andere Track-ID,
// gleicher Haupt-Künstler und gleicher (normalisierter) Titel.
// Die Sortierung bevorzugt ähnliche Länge, gleiches Album und
// ausdrücklich als "Clean" markierte Titel.
function pickCleanCandidates(original, searchItems) {

    const originalTitle = normalizeTrackTitle(original.name);
    const mainArtist = normalizeArtistName(original.artists?.[0]?.name);

    const seen = new Set();
    const candidates = [];

    for (const item of searchItems) {

        if (!item || !item.id || item.id === original.id || seen.has(item.id)) {
            continue;
        }

        seen.add(item.id);

        // Nur eindeutig nicht-explizite Treffer zählen.
        if (item.explicit !== false) {
            continue;
        }

        if (normalizeTrackTitle(item.name) !== originalTitle) {
            continue;
        }

        const candidateArtists = (item.artists || []).map(a => normalizeArtistName(a.name));

        if (!candidateArtists.includes(mainArtist)) {
            continue;
        }

        const durationDiff = Math.abs(
            (item.duration_ms || 0) - (original.duration_ms || 0)
        );

        if (original.duration_ms && item.duration_ms &&
            durationDiff > CLEAN_MAX_DURATION_DIFF_MS) {
            continue;
        }

        let score = 0;

        score -= durationDiff / 1000;

        if (item.album?.name && item.album.name === original.album?.name) {
            score += 5;
        }

        if (hasCleanTag(item.name)) {
            score += 3;
        }

        candidates.push({
            track: item,
            score,
            matchType: hasCleanTag(item.name) ? "Tagged clean" : "Unmarked"
        });
    }

    candidates.sort((a, b) => b.score - a.score);

    return candidates;
}


// Lädt einen einzelnen Titel (GET /tracks/{id} - der Batch-
// Endpoint ist in Development Mode nicht verlässlich verfügbar).
async function fetchTrackById(trackId, onWaiting) {

    const response = await fetchSpotifyApi(
        `https://api.spotify.com/v1/tracks/${trackId}`,
        undefined,
        onWaiting
    );

    if (!response.ok) {
        throw new Error(await buildApiErrorMessage(response, "Couldn't load the track"));
    }

    return response.json();
}


async function searchTracks(query, onWaiting) {

    const params = new URLSearchParams({
        q: query,
        type: "track",
        limit: String(CLEAN_SEARCH_LIMIT)
    });

    const response = await fetchSpotifyApi(
        `https://api.spotify.com/v1/search?${params.toString()}`,
        undefined,
        onWaiting
    );

    if (!response.ok) {
        throw new Error(await buildApiErrorMessage(response, "Search failed"));
    }

    const data = await response.json();

    return data?.tracks?.items || [];
}


// Sucht zu einem Original-Track die Clean-Alternativen.
// Rückgabe: { status, candidates } mit status
// "already-clean" | "found" | "not-found".
async function findCleanVersions(original, onWaiting) {

    if (original.explicit === false) {
        return { status: "already-clean", candidates: [] };
    }

    const title = original.name || "";
    const artist = original.artists?.[0]?.name || "";

    // Erst die gezielte Feldsuche, danach eine freie Suche mit
    // "Clean"-Zusatz, falls die erste nichts Passendes liefert.
    const queries = [
        `track:"${title.replace(/"/g, " ")}" artist:"${artist.replace(/"/g, " ")}"`,
        `${title} ${artist} clean`
    ];

    for (const query of queries) {

        const items = await searchTracks(query, onWaiting);
        const candidates = pickCleanCandidates(original, items);

        if (candidates.length > 0) {
            return { status: "found", candidates };
        }
    }

    return { status: "not-found", candidates: [] };
}


function describeCleanStatus(status) {

    if (status === "already-clean") {
        return "Already clean";
    }

    if (status === "found") {
        return "Clean version found";
    }

    if (status === "error") {
        return "Error";
    }

    return "No clean version found";
}


// --------------------------------------------------
// Einzelsuche
// --------------------------------------------------

function buildCleanTrackRowHtml(track, label) {

    const covers = track.album?.images || [];
    const thumbnailUrl = covers[covers.length - 1]?.url;

    const cover = thumbnailUrl ?
        `<img class="track-preview-cover" src="${escapeHtml(thumbnailUrl)}" alt="">` :
        "";

    const badge = track.explicit === true ?
        `<span class="clean-badge clean-badge--explicit">E</span>` : "";

    const link = track.uri ? `
        <a class="track-preview-open" href="${escapeHtml(track.uri)}"
           aria-label="Open &quot;${escapeHtml(track.name || "track")}&quot; in Spotify">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>
                <path d="M15 3h6v6"></path>
                <path d="M10 14L21 3"></path>
            </svg>
        </a>` : "";

    return `
        <div class="clean-result-row">
            <p class="clean-result-label">${escapeHtml(label)}</p>
            <div class="track-preview-item">
                ${cover}
                <span>${escapeHtml(track.name || "Unknown track")} — ${escapeHtml(formatTrackArtists(track))}</span>
                ${badge}
                ${link}
            </div>
        </div>
    `;
}


async function runCleanSingleSearch() {

    const button = document.getElementById("clean-single-button");
    const input = document.getElementById("clean-single-input");
    const result = document.getElementById("clean-single-result");

    if (!button || !input || !result || button.disabled) {
        return;
    }

    const value = input.value.trim();

    if (!value) {
        result.textContent = "Type a title or paste a track link first.";
        return;
    }

    button.disabled = true;
    result.textContent = "Searching...";

    const onWaiting = (seconds, attempt, reason) => {
        result.textContent = buildRateLimitMessage(seconds, reason);
    };

    try {

        let original;

        const trackId = extractTrackId(value);

        if (trackId) {

            original = await fetchTrackById(trackId, onWaiting);

        } else {

            // Freie Texteingabe: bester Treffer wird zum Original.
            const hits = await searchTracks(value, onWaiting);

            if (hits.length === 0) {
                result.textContent = "No track found for that search.";
                return;
            }

            // Bevorzugt einen expliziten Treffer als Referenz, sonst Top-Treffer.
            original = hits.find(hit => hit.explicit === true) || hits[0];
        }

        const { status, candidates } = await findCleanVersions(original, onWaiting);

        let html = buildCleanTrackRowHtml(original, "Original");

        if (status === "already-clean") {

            html += `<p class="clean-result-note">This one has no explicit label already. Nothing to swap.</p>`;

        } else if (status === "found") {

            html += buildCleanTrackRowHtml(
                candidates[0].track,
                `Best match · ${candidates[0].matchType}`
            );

            for (const alt of candidates.slice(1, 3)) {
                html += buildCleanTrackRowHtml(alt.track, `Alternative · ${alt.matchType}`);
            }

        } else {

            html += `<p class="clean-result-note">No clean version found. Spotify might simply not have one.</p>`;
        }

        result.innerHTML = html;

    } catch (error) {

        console.error(error);
        result.textContent = error.message || "Search didn't work out.";
        await updateLoginStatus();

    } finally {

        button.disabled = false;
    }
}


// --------------------------------------------------
// Batch (TXT -> CSV)
// --------------------------------------------------

async function loadCleanBatchFile(fileList) {

    const info = document.getElementById("clean-file-info");
    const batchButton = document.getElementById("clean-batch-button");
    const result = document.getElementById("clean-batch-result");

    const file = fileList && fileList[0];

    if (!file || cleanBatchRunning) {
        return;
    }

    result.textContent = "";

    if (!/\.txt$/i.test(file.name) && file.type !== "text/plain") {
        info.hidden = false;
        info.textContent = "That's not a .txt file.";
        return;
    }

    const text = await file.text();
    const { trackIds, invalidEntries, duplicateCount } = parseTrackLines(text);

    cleanBatchTrackIds = trackIds;
    cleanBatchFileName = file.name;

    const parts = [`${trackIds.length} tracks loaded from "${file.name}".`];

    if (duplicateCount > 0) {
        parts.push(`${duplicateCount} duplicates skipped.`);
    }

    if (invalidEntries.length > 0) {
        parts.push(`${invalidEntries.length} invalid lines ignored.`);
    }

    info.hidden = false;
    info.textContent = parts.join(" ");

    batchButton.hidden = trackIds.length === 0;
}


// Baut aus den Ergebniszeilen den CSV-Text (Semikolon-getrennt,
// passend zum Export, damit deutsches Excel ihn direkt öffnet).
function buildCleanCsv(rows) {

    const lines = [CLEAN_CSV_COLUMNS.join(";")];

    for (const row of rows) {
        lines.push(CLEAN_CSV_COLUMNS.map(col => sanitizeExportField(row[col])).join(";"));
    }

    return lines.join("\r\n");
}


async function runCleanBatch() {

    const batchButton = document.getElementById("clean-batch-button");
    const cancelButton = document.getElementById("clean-cancel-button");
    const progressBar = document.getElementById("clean-progress");
    const result = document.getElementById("clean-batch-result");

    if (cleanBatchRunning || cleanBatchTrackIds.length === 0) {
        return;
    }

    cleanBatchRunning = true;
    cleanBatchCancelRequested = false;
    batchButton.disabled = true;
    cancelButton.hidden = false;
    progressBar.hidden = false;
    progressBar.value = 0;

    const total = cleanBatchTrackIds.length;
    const rows = [];
    const counts = { found: 0, "already-clean": 0, "not-found": 0, error: 0 };
    let stopMessage = "";

    try {

        for (let index = 0; index < total; index++) {

            if (cleanBatchCancelRequested) {
                break;
            }

            const trackId = cleanBatchTrackIds[index];
            const row = Object.fromEntries(CLEAN_CSV_COLUMNS.map(col => [col, ""]));
            row["Original URI"] = `spotify:track:${trackId}`;

            result.textContent = `Checking track ${index + 1} of ${total}...`;

            const onWaiting = (seconds, attempt, reason) => {
                result.textContent = buildRateLimitMessage(seconds, reason);
            };

            try {

                const original = await fetchTrackById(trackId, onWaiting);

                row["Original Name"] = original.name;
                row["Original Artist(s)"] = formatTrackArtists(original);
                row["Original Explicit"] = original.explicit === true ? "yes" :
                    (original.explicit === false ? "no" : "unknown");

                const { status, candidates } = await findCleanVersions(original, onWaiting);

                row["Status"] = describeCleanStatus(status);
                counts[status]++;

                if (status === "found") {

                    const best = candidates[0];

                    row["Match Type"] = best.matchType;
                    row["Clean URI"] = best.track.uri;
                    row["Clean Name"] = best.track.name;
                    row["Clean Artist(s)"] = formatTrackArtists(best.track);
                    row["Clean Album"] = best.track.album?.name || "";
                    row["Clean Duration (ms)"] = best.track.duration_ms;

                } else if (status === "already-clean") {

                    row["Clean URI"] = original.uri;
                    row["Clean Name"] = original.name;
                    row["Clean Artist(s)"] = formatTrackArtists(original);
                    row["Clean Album"] = original.album?.name || "";
                    row["Clean Duration (ms)"] = original.duration_ms;
                }

            } catch (error) {

                console.error(error);

                row["Status"] = `Error: ${error.message}`;
                counts.error++;

                // Ohne gültige Sitzung oder bei gesperrter Quota bringt
                // Weitermachen nichts - Batch stoppen, Teilergebnis sichern.
                if (error instanceof RateLimitAbortError) {
                    row["Status"] = "Stopped: rate limit";
                    counts.error--;
                    rows.push(row);
                    throw error;
                }

                if (/Session expired|Not connected/.test(error.message)) {
                    rows.push(row);
                    throw error;
                }
            }

            rows.push(row);
            progressBar.value = Math.round(((index + 1) / total) * 100);

            await new Promise(resolve => setTimeout(resolve, CLEAN_BATCH_DELAY_MS));
        }

    } catch (error) {

        stopMessage = (error.message || "Batch stopped unexpectedly.") +
            ` Stopped after ${Math.max(rows.length - 1, 0)} of ${total} tracks.`;

        if (!(error instanceof RateLimitAbortError)) {
            await updateLoginStatus();
        }
    }

    if (rows.length > 0) {

        const baseName = sanitizeFileName(cleanBatchFileName.replace(/\.txt$/i, ""));
        const fileName = `${baseName}_clean.csv`;

        // BOM, damit Excel UTF-8 (Umlaute etc.) korrekt erkennt.
        triggerTextFileDownload(
            fileName,
            "﻿" + buildCleanCsv(rows),
            "text/csv;charset=utf-8"
        );

        const summary =
            `${counts.found} clean versions found, ` +
            `${counts["already-clean"]} already clean, ` +
            `${counts["not-found"]} without alternative` +
            (counts.error > 0 ? `, ${counts.error} errors` : "");

        const prefix = stopMessage ? `${stopMessage} ` :
            (cleanBatchCancelRequested ? "Cancelled. " : "Done. ");

        result.textContent = `${prefix}${summary}. Saved ${rows.length} rows to "${fileName}".`;

        pulseCard(result.closest(".card"));
    }

    cleanBatchRunning = false;
    batchButton.disabled = false;
    cancelButton.hidden = true;
    progressBar.hidden = true;
}


function setupCleanDropZone() {

    const dropZone = document.getElementById("clean-drop-zone");
    const fileInput = document.getElementById("clean-file-input");

    if (!dropZone || !fileInput) {
        console.warn("The Clean Finder drop zone was not found in the HTML.");
        return;
    }

    dropZone.addEventListener("click", () => fileInput.click());

    dropZone.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            fileInput.click();
        }
    });

    fileInput.addEventListener("change", async (event) => {
        await loadCleanBatchFile(event.target.files);
        fileInput.value = "";
    });

    ["dragenter", "dragover"].forEach(eventName => {
        dropZone.addEventListener(eventName, (event) => {
            event.preventDefault();
            event.stopPropagation();
            dropZone.classList.add("drop-zone--active");
        });
    });

    ["dragleave", "drop"].forEach(eventName => {
        dropZone.addEventListener(eventName, (event) => {
            event.preventDefault();
            event.stopPropagation();
            dropZone.classList.remove("drop-zone--active");
        });
    });

    dropZone.addEventListener("drop", async (event) => {
        await loadCleanBatchFile(event.dataTransfer?.files);
    });
}


// --------------------------------------------------
// Panel-Navigation (Swipe / Pfeile / Punkte / Tastatur)
// --------------------------------------------------

function setupPanelNavigation() {

    const panelsContainer = document.getElementById("panels");
    const dotsContainer = document.getElementById("panel-dots");
    const prevButton = document.getElementById("panel-prev");
    const nextButton = document.getElementById("panel-next");

    if (!panelsContainer || !dotsContainer || !prevButton || !nextButton) {
        console.warn("Panel navigation: the required elements are missing from the HTML.");
        return;
    }

    const panels = Array.from(panelsContainer.querySelectorAll(".panel"));

    panels.forEach((panel, index) => {

        const dot = document.createElement("button");
        dot.type = "button";
        dot.className = "panel-dot";
        dot.setAttribute("aria-label", panel.dataset.panelLabel || `Panel ${index + 1}`);
        dot.addEventListener("click", () => scrollToPanel(index));

        dotsContainer.appendChild(dot);
    });

    const dots = Array.from(dotsContainer.querySelectorAll(".panel-dot"));

    function getCurrentIndex() {
        const width = panelsContainer.clientWidth || 1;
        return Math.round(panelsContainer.scrollLeft / width);
    }

    // Setzt den aktiven Zustand von Punkten und Pfeil-Buttons direkt,
    // unabhängig von "scroll"-Events. Bei einem Klick auf einen Punkt
    // oder Pfeil soll die Farbe sofort wechseln, nicht erst wenn der
    // (in manchen Browsern unzuverlässig feuernde) Scroll-Event der
    // Smooth-Scroll-Animation eintrifft.
    function setActiveIndex(index) {

        dots.forEach((dot, dotIndex) => {
            dot.classList.toggle("panel-dot--active", dotIndex === index);
        });

        prevButton.disabled = index === 0;
        nextButton.disabled = index === panels.length - 1;
    }

    function scrollToPanel(index) {

        const clampedIndex = Math.max(0, Math.min(index, panels.length - 1));

        panelsContainer.scrollTo({
            left: clampedIndex * panelsContainer.clientWidth,
            behavior: "smooth"
        });

        setActiveIndex(clampedIndex);
    }

    function updateActiveState() {
        setActiveIndex(getCurrentIndex());
    }

    // Scroll-Events feuern beim Wischen sehr häufig - per
    // requestAnimationFrame gebündelt, um nicht bei jedem Pixel
    // Fortschritt Dots/Buttons neu zu berechnen.
    let scrollUpdateScheduled = false;

    panelsContainer.addEventListener("scroll", () => {

        if (scrollUpdateScheduled) {
            return;
        }

        scrollUpdateScheduled = true;

        requestAnimationFrame(() => {
            updateActiveState();
            scrollUpdateScheduled = false;
        });
    });

    window.addEventListener("resize", updateActiveState);

    prevButton.addEventListener("click", () => scrollToPanel(getCurrentIndex() - 1));
    nextButton.addEventListener("click", () => scrollToPanel(getCurrentIndex() + 1));

    // Pfeiltasten nur außerhalb von Eingabefeldern abfangen, sonst
    // könnte man z. B. im Textfeld nicht mehr mit den Pfeiltasten
    // den Cursor bewegen.
    document.addEventListener("keydown", (event) => {

        const activeTag = document.activeElement?.tagName;
        const isTypingContext = activeTag === "INPUT" || activeTag === "TEXTAREA";

        if (isTypingContext) {
            return;
        }

        if (event.key === "ArrowLeft") {
            scrollToPanel(getCurrentIndex() - 1);
        } else if (event.key === "ArrowRight") {
            scrollToPanel(getCurrentIndex() + 1);
        }
    });

    updateActiveState();
}


// --------------------------------------------------
// Event-Listener
// --------------------------------------------------

function addClickListener(elementId, handler) {

    const element = document.getElementById(elementId);

    if (!element) {
        console.warn(`The element with id="${elementId}" was not found in the HTML.`);
        return;
    }

    element.addEventListener("click", handler);
}


function addChangeListener(elementId, handler) {

    const element = document.getElementById(elementId);

    if (!element) {
        console.warn(`The element with id="${elementId}" was not found in the HTML.`);
        return;
    }

    element.addEventListener("change", handler);
}

addClickListener("login-button", handleLoginButtonClick);
addClickListener("validate-button", validateTracks);
addClickListener("create-playlist-button", createPlaylist);
addClickListener("create-playlists-from-files-button", createPlaylistsFromFiles);
addClickListener("clear-file-queue-button", clearFileQueue);
addClickListener("export-playlist-button", exportPlaylist);
addClickListener("playback-refresh-button", refreshPlaybackState);
addChangeListener("playback-auto-toggle", (event) => togglePlaybackAutoRefresh(event.target.checked));
addClickListener("clean-single-button", runCleanSingleSearch);
addClickListener("clean-batch-button", runCleanBatch);
addClickListener("clean-cancel-button", () => { cleanBatchCancelRequested = true; });
addClickListener("load-playlists-button", loadMyPlaylists);
addClickListener("export-selected-playlists-button", exportSelectedPlaylists);
addChangeListener("select-all-playlists-toggle", (event) => toggleSelectAllPlaylists(event.target.checked));

// --------------------------------------------------
// Anwendung starten
// --------------------------------------------------

setupFileDropZone();
setupCleanDropZone();
setupPanelNavigation();
handleAuthorizationCallback();
updateLoginStatus();

// Enter im Einzelsuche-Feld startet die Suche.
document.getElementById("clean-single-input")?.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
        event.preventDefault();
        runCleanSingleSearch();
    }
});
