// shared hardened youtube adblock runtime userscript and mv3 asset generator

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PytbConfig {
    pub enabled: bool,
    pub mode: String, // "wire+js" | "hybrid" | "userscript" | "embed"
    pub sponsorblock_enabled: bool,
    pub sponsorblock_categories: Vec<String>,
    pub sabr_ssai_scrub: bool,
    pub decoy_telemetry_spoof: bool,
    pub embed_fallback_on_lock: bool,
    pub show_badge: bool,
    pub whitelist_channels: Vec<String>,
    pub proxy_port: u16,
}

impl Default for PytbConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: "wire+js".to_string(),
            sponsorblock_enabled: true,
            sponsorblock_categories: vec![
                "sponsor".to_string(),
                "selfpromo".to_string(),
                "intro".to_string(),
                "outro".to_string(),
                "interaction".to_string(),
                "preview".to_string(),
                "music_offtopic".to_string(),
                "filler".to_string(),
            ],
            sabr_ssai_scrub: true,
            decoy_telemetry_spoof: true,
            embed_fallback_on_lock: true,
            show_badge: true,
            whitelist_channels: Vec::new(),
            proxy_port: 8787,
        }
    }
}

// core hardened scriptlet runtime executed in page main world or injected via mitm
pub const PYTB_CORE_JS: &str = r#"(() => {
    'use strict';
    if (window.__pYTBAdblockBootstrapped) {
        return;
    }
    window.__pYTBAdblockBootstrapped = true;

    const DEFAULT_CFG = {
        enabled: true,
        mode: 'wire+js',
        sponsorblock_enabled: true,
        sponsorblock_categories: ['sponsor', 'selfpromo', 'intro', 'outro', 'interaction', 'preview', 'music_offtopic', 'filler'],
        sabr_ssai_scrub: true,
        decoy_telemetry_spoof: true,
        embed_fallback_on_lock: true,
        show_badge: true,
        whitelist_channels: [],
        proxy_port: 8787
    };

    let cfg = Object.assign({}, DEFAULT_CFG, window.__pYTB_CONFIG__ || {});
    let blockedAds = 0;
    let skippedSponsors = 0;
    let currentVideoId = null;
    let currentSegments = [];
    const sbCache = new Map();
    const videoStateMap = new WeakMap();
    const xhrSanitizedMap = new WeakMap();
    const nativeToStringMap = new WeakMap();

    const MAX_SANITIZE_DEPTH = 28;
    const MAX_SKIP_ATTEMPTS = 10;
    const SKIP_COOLDOWN_MS = 220;
    const DOM_PASS_DEBOUNCE_MS = 60;
    let resumeAttempts = 0;
    let domPassTimer = null;
    let observerAttached = false;

    const AD_HINT_RE = /adPlacements|playerAds|adSlots|adSlotRenderer|enforcementMessageViewModel|bkaEnforcementMessageViewModel|promotedSparkles|promotedVideoRenderer|bannerPromoRenderer|statementBannerRenderer|displayAdRenderer|mealbarPromoRenderer|primetimePromoRenderer|adBreakHeartbeatParams/;
    const AD_TELEMETRY_URL_RE = /(\/pagead\/|\/api\/stats\/ads|doubleclick\.net|googlesyndication\.com|adservice\.google\.com|\/ptracking\?.*ad_type=|googleadservices\.com)/i;

    const AD_RENDERER_KEYS = new Set([
        'adSlotRenderer',
        'inFeedAdLayoutRenderer',
        'promotedSparklesWebRenderer',
        'promotedSparklesTextSearchRenderer',
        'promotedVideoRenderer',
        'compactPromotedVideoRenderer',
        'compactPromotedItemRenderer',
        'bannerPromoRenderer',
        'statementBannerRenderer',
        'brandVideoSingletonRenderer',
        'brandVideoShelfRenderer',
        'displayAdRenderer',
        'searchPyvRenderer',
        'videoMastheadAdRenderer',
        'primetimePromoRenderer',
        'mealbarPromoRenderer',
        'enforcementMessageViewModel',
        'bkaEnforcementMessageViewModel'
    ]);

    const AD_ARRAY_KEYS = new Set(['adPlacements', 'playerAds', 'adSlots']);

    const SKIP_SELECTORS = [
        '.ytp-skip-ad-button',
        '.ytp-ad-skip-button',
        '.ytp-ad-skip-button-modern',
        '.ytp-ad-survey-answer-button'
    ].join(',');

    const CSS_RULES = `
        ytd-ad-slot-renderer,
        ytd-in-feed-ad-layout-renderer,
        ytd-banner-promo-renderer,
        ytd-statement-banner-renderer,
        ytd-video-masthead-ad-v3-renderer,
        ytd-primetime-promo-renderer,
        ytd-promoted-sparkles-web-renderer,
        ytd-promoted-sparkles-text-search-renderer,
        ytd-display-ad-renderer,
        ytd-compact-promoted-video-renderer,
        ytd-companion-slot-renderer,
        ytd-action-companion-ad-renderer,
        ytd-player-legacy-desktop-watch-ads-renderer,
        ytd-mealbar-promo-renderer,
        ytm-promoted-sparkles-web-renderer,
        ytm-companion-ad-renderer,
        ytd-reel-video-renderer:has(ytd-ad-slot-renderer),
        #player-ads,
        #masthead-ad,
        .ytp-ad-module,
        .ytp-ad-overlay-container,
        .ytp-ad-image-overlay,
        .ytp-ad-text-overlay,
        ytd-enforcement-message-view-model,
        tp-yt-paper-dialog:has(ytd-enforcement-message-view-model) {
            display: none !important;
        }
        #pYTB-hud-badge {
            position: fixed;
            bottom: 14px;
            right: 14px;
            z-index: 2147483647;
            background: rgba(15, 18, 24, 0.88);
            color: #9ef0a5;
            border: 1px solid rgba(110, 231, 183, 0.35);
            border-radius: 8px;
            padding: 6px 10px;
            font: 12px/1.35 ui-monospace, Consolas, monospace;
            pointer-events: none;
            backdrop-filter: blur(6px);
            box-shadow: 0 4px 14px rgba(0, 0, 0, 0.35);
        }
    `;

    // preserve native Function.prototype.toString branding against kevlar integrity checks
    const origFnToString = Function.prototype.toString;
    const maskedToString = function toString() {
        if (nativeToStringMap.has(this)) {
            return nativeToStringMap.get(this);
        }
        return origFnToString.call(this);
    };
    nativeToStringMap.set(maskedToString, origFnToString.call(origFnToString));
    try {
        Object.defineProperty(Function.prototype, 'toString', {
            configurable: true,
            writable: true,
            value: maskedToString
        });
    } catch (_) {}

    function wrapNativeFn(orig, wrapper) {
        try {
            nativeToStringMap.set(wrapper, origFnToString.call(orig));
        } catch (_) {}
        return wrapper;
    }

    function updateBadge() {
        if (!cfg.show_badge || !document.body) {
            const old = document.getElementById('pYTB-hud-badge');
            if (old) old.remove();
            return;
        }
        let el = document.getElementById('pYTB-hud-badge');
        if (!el) {
            el = document.createElement('div');
            el.id = 'pYTB-hud-badge';
            document.body.appendChild(el);
        }
        el.textContent = `pYTB [${cfg.mode}] | Ads:${blockedAds} | SB:${skippedSponsors}`;
    }

    function notifyStat(kind) {
        if (kind === 'ad') blockedAds++;
        if (kind === 'sb') skippedSponsors++;
        updateBadge();
        try {
            window.postMessage({ type: 'pYTB_STAT', kind, blockedAds, skippedSponsors }, '*');
        } catch (_) {}
    }

    function isChannelWhitelisted(root) {
        if (!cfg.whitelist_channels || cfg.whitelist_channels.length === 0) {
            return false;
        }
        const author =
            root?.videoDetails?.author ||
            root?.videoDetails?.channelId ||
            root?.microformat?.playerMicroformatRenderer?.ownerChannelName ||
            '';
        if (!author) return false;
        const lower = String(author).toLowerCase();
        return cfg.whitelist_channels.some((c) => lower.includes(String(c).toLowerCase()));
    }

    function isAdEntry(item) {
        if (!item || typeof item !== 'object') return false;
        for (const key of AD_RENDERER_KEYS) {
            if (Object.prototype.hasOwnProperty.call(item, key)) return true;
        }
        const renderer =
            item.richItemRenderer?.content ||
            item.richSectionRenderer?.content ||
            item.itemSectionRenderer?.contents?.[0];
        if (renderer && typeof renderer === 'object') {
            for (const key of AD_RENDERER_KEYS) {
                if (Object.prototype.hasOwnProperty.call(renderer, key)) return true;
            }
        }
        return false;
    }

    function sanitizePayload(root) {
        if (!cfg.enabled || !root || typeof root !== 'object') return root;
        if (isChannelWhitelisted(root)) return root;

        let strippedCount = 0;
        const seen = new WeakSet();
        const stack = [{ node: root, depth: 0 }];

        while (stack.length > 0) {
            const { node, depth } = stack.pop();
            if (!node || typeof node !== 'object' || seen.has(node) || depth > MAX_SANITIZE_DEPTH) {
                continue;
            }
            seen.add(node);

            if (Array.isArray(node)) {
                for (let i = node.length - 1; i >= 0; i--) {
                    if (isAdEntry(node[i])) {
                        node.splice(i, 1);
                        strippedCount++;
                    } else if (node[i] && typeof node[i] === 'object') {
                        stack.push({ node: node[i], depth: depth + 1 });
                    }
                }
                continue;
            }

            for (const key of AD_ARRAY_KEYS) {
                if (Array.isArray(node[key]) && node[key].length > 0) {
                    strippedCount += node[key].length;
                    node[key] = [];
                }
            }

            if (Object.prototype.hasOwnProperty.call(node, 'adBreakHeartbeatParams')) {
                delete node.adBreakHeartbeatParams;
                strippedCount++;
            }

            if (node.auxiliaryUi?.messageRenderers) {
                if (node.auxiliaryUi.messageRenderers.enforcementMessageViewModel) strippedCount++;
                delete node.auxiliaryUi.messageRenderers.enforcementMessageViewModel;
                delete node.auxiliaryUi.messageRenderers.bkaEnforcementMessageViewModel;
            }

            const keys = Object.keys(node);
            for (let i = 0; i < keys.length; i++) {
                const key = keys[i];
                const child = node[key];
                if (AD_RENDERER_KEYS.has(key)) {
                    delete node[key];
                    strippedCount++;
                } else if (child && typeof child === 'object') {
                    stack.push({ node: child, depth: depth + 1 });
                }
            }
        }

        if (strippedCount > 0) {
            notifyStat('ad');
        }
        return root;
    }

    function hookWindowGlobal(propName) {
        let internalValue;
        const descriptor = Object.getOwnPropertyDescriptor(window, propName);
        if (descriptor && descriptor.configurable === false) {
            if (descriptor.value && typeof descriptor.value === 'object') {
                sanitizePayload(descriptor.value);
            }
            return;
        }
        if (descriptor && 'value' in descriptor && descriptor.value !== undefined) {
            internalValue = sanitizePayload(descriptor.value);
        }
        Object.defineProperty(window, propName, {
            configurable: true,
            enumerable: true,
            get() {
                return internalValue;
            },
            set(nextValue) {
                internalValue = sanitizePayload(nextValue);
            }
        });
    }

    function extractRequestUrl(input) {
        if (typeof input === 'string') return input;
        if (input && typeof input === 'object') {
            try {
                const urlDesc = Object.getOwnPropertyDescriptor(Request.prototype, 'url');
                if (urlDesc && urlDesc.get && input instanceof Request) {
                    return urlDesc.get.call(input);
                }
            } catch (_) {}
            if (typeof input.url === 'string') return input.url;
        }
        return '';
    }

    function installStealthHooks() {
        hookWindowGlobal('ytInitialPlayerResponse');
        hookWindowGlobal('ytInitialData');

        // neutralize telemetry differential probe via synthetic ok/204 fetch & sendBeacon stub
        const nativeFetch = window.fetch;
        if (typeof nativeFetch === 'function') {
            const patchedFetch = wrapNativeFn(nativeFetch, function fetch(input, init) {
                if (cfg.enabled && cfg.decoy_telemetry_spoof) {
                    const url = extractRequestUrl(input);
                    if (AD_TELEMETRY_URL_RE.test(url)) {
                        notifyStat('ad');
                        if (url.endsWith('.js') || url.includes('ad_status.js')) {
                            return Promise.resolve(new Response('window.canRunAds=true;window.isAdBlockActive=false;', {
                                status: 200,
                                headers: { 'Content-Type': 'application/javascript' }
                            }));
                        }
                        return Promise.resolve(new Response(null, { status: 204 }));
                    }
                }
                return nativeFetch.apply(this, arguments);
            });
            window.fetch = patchedFetch;
        }

        if (typeof navigator.sendBeacon === 'function') {
            const nativeBeacon = navigator.sendBeacon;
            navigator.sendBeacon = wrapNativeFn(nativeBeacon, function sendBeacon(url, data) {
                if (cfg.enabled && cfg.decoy_telemetry_spoof && typeof url === 'string' && AD_TELEMETRY_URL_RE.test(url)) {
                    notifyStat('ad');
                    return true;
                }
                return nativeBeacon.apply(this, arguments);
            });
        }

        const nativeParse = JSON.parse;
        JSON.parse = wrapNativeFn(nativeParse, function parse(text, reviver) {
            const parsed = nativeParse.call(this, text, reviver);
            if (cfg.enabled && typeof text === 'string' && AD_HINT_RE.test(text)) {
                return sanitizePayload(parsed);
            }
            return parsed;
        });

        const nativeRespJson = Response.prototype.json;
        Response.prototype.json = wrapNativeFn(nativeRespJson, function json() {
            const url = typeof this.url === 'string' ? this.url : '';
            const promise = nativeRespJson.call(this);
            if (!cfg.enabled || !url.includes('/youtubei/')) {
                return promise;
            }
            return promise.then((data) => sanitizePayload(data));
        });

        const xhrRespDesc = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, 'response');
        if (xhrRespDesc && xhrRespDesc.get && xhrRespDesc.configurable) {
            Object.defineProperty(XMLHttpRequest.prototype, 'response', {
                configurable: true,
                enumerable: xhrRespDesc.enumerable,
                get: wrapNativeFn(xhrRespDesc.get, function response() {
                    const value = xhrRespDesc.get.call(this);
                    if (
                        cfg.enabled &&
                        this.responseType === 'json' &&
                        value &&
                        typeof value === 'object' &&
                        typeof this.responseURL === 'string' &&
                        this.responseURL.includes('/youtubei/') &&
                        !xhrSanitizedMap.has(this)
                    ) {
                        xhrSanitizedMap.set(this, true);
                        sanitizePayload(value);
                    }
                    return value;
                })
            });
        }
    }

    function injectStyle() {
        const target = document.head || document.documentElement;
        if (!target || document.getElementById('pYTB-adblock-css')) return;
        const style = document.createElement('style');
        style.id = 'pYTB-adblock-css';
        style.textContent = CSS_RULES;
        target.appendChild(style);
    }

    function isVisibleRealSkipButton(btn) {
        if (!(btn instanceof HTMLElement) || btn.offsetParent === null) return false;
        const rect = btn.getBoundingClientRect();
        if (rect.width <= 1 || rect.height <= 1) return false;
        const cs = window.getComputedStyle(btn);
        return cs.visibility !== 'hidden' && cs.opacity !== '0' && cs.pointerEvents !== 'none';
    }

    function restoreVideoState(video) {
        const state = videoStateMap.get(video);
        if (!state) return;
        video.playbackRate = state.rate;
        video.muted = state.muted;
        videoStateMap.delete(video);
    }

    function handlePlayerAds() {
        if (!cfg.enabled || !cfg.sabr_ssai_scrub) return;
        const players = document.querySelectorAll('.html5-video-player');
        for (let p = 0; p < players.length; p++) {
            const player = players[p];
            const video = player.querySelector('video');
            if (!video) continue;

            const isAdPlaying =
                player.classList.contains('ad-showing') ||
                player.classList.contains('ad-interrupting');

            if (!isAdPlaying) {
                restoreVideoState(video);
                continue;
            }

            let state = videoStateMap.get(video);
            if (!state) {
                state = {
                    rate: video.playbackRate || 1,
                    muted: video.muted,
                    attempts: 0,
                    lastSkipAt: 0
                };
                videoStateMap.set(video, state);
                notifyStat('ad');
            }

            video.muted = true;

            // guard against youtube 50ms decoy skip button honeypots
            const skipBtns = player.querySelectorAll(SKIP_SELECTORS);
            for (let i = 0; i < skipBtns.length; i++) {
                if (isVisibleRealSkipButton(skipBtns[i])) {
                    skipBtns[i].click();
                }
            }

            const isLive = player.classList.contains('ytp-live');
            const now = Date.now();
            if (
                !isLive &&
                state.attempts < MAX_SKIP_ATTEMPTS &&
                now - state.lastSkipAt >= SKIP_COOLDOWN_MS &&
                Number.isFinite(video.duration) &&
                video.duration > 0 &&
                video.duration < 36000
            ) {
                video.playbackRate = 16;
                const targetTime = Math.max(video.currentTime, video.duration - 0.12);
                if (targetTime > video.currentTime) {
                    video.currentTime = targetTime;
                }
                state.attempts++;
                state.lastSkipAt = now;
            }
        }
    }

    function getVideoIdFromUrl() {
        try {
            const u = new URL(window.location.href);
            if (u.searchParams.has('v')) return u.searchParams.get('v');
            const m = u.pathname.match(/\/(?:shorts|embed|live)\/([a-zA-Z0-9_-]{6,})/);
            return m ? m[1] : null;
        } catch (_) {
            return null;
        }
    }

    function swapToEmbedFallback(videoId) {
        if (!videoId || document.getElementById('pYTB-embed-fallback')) return;
        const hostPlayer = document.querySelector('#movie_player, ytd-player #container');
        if (!hostPlayer) return;
        const vid = hostPlayer.querySelector('video');
        const startSec = vid ? Math.floor(vid.currentTime || 0) : 0;
        if (vid) {
            try { vid.pause(); } catch (_) {}
        }
        const iframe = document.createElement('iframe');
        iframe.id = 'pYTB-embed-fallback';
        iframe.src = `https://www.youtube-nocookie.com/embed/${encodeURIComponent(videoId)}?autoplay=1&start=${startSec}`;
        iframe.style.cssText = 'width:100%;height:100%;border:0;position:absolute;inset:0;z-index:9999;background:#000;';
        iframe.allow = 'autoplay; encrypted-media; picture-in-picture; fullscreen';
        iframe.allowFullscreen = true;
        hostPlayer.style.position = 'relative';
        hostPlayer.appendChild(iframe);
        notifyStat('ad');
    }

    function clearEnforcementDialogs() {
        if (!cfg.enabled) return;
        const enforcement = document.querySelector('ytd-enforcement-message-view-model');
        if (!enforcement) return;

        notifyStat('ad');
        const dialog = enforcement.closest('tp-yt-paper-dialog');
        if (dialog) dialog.remove();
        else enforcement.remove();

        const backdrops = document.querySelectorAll('tp-yt-iron-overlay-backdrop');
        for (let i = 0; i < backdrops.length; i++) {
            backdrops[i].removeAttribute('opened');
            backdrops[i].remove();
        }

        if (document.body?.style.overflow === 'hidden' || document.body?.style.overflowY === 'hidden') {
            document.body.style.setProperty('overflow', 'auto', 'important');
        }
        if (document.documentElement?.style.overflow === 'hidden') {
            document.documentElement.style.setProperty('overflow', 'auto', 'important');
        }

        const video = document.querySelector('.html5-video-player video');
        if (video && video.paused && resumeAttempts < 3) {
            resumeAttempts++;
            video.play().catch(() => {});
        } else if ((cfg.mode === 'embed' || cfg.embed_fallback_on_lock) && resumeAttempts >= 3) {
            const vidId = getVideoIdFromUrl();
            if (vidId) swapToEmbedFallback(vidId);
        }
    }

    // privacy-preserving sponsorblock 4-char sha256 k-anonymity client
    async function sha256Hex(str) {
        const buf = new TextEncoder().encode(str);
        const digest = await crypto.subtle.digest('SHA-256', buf);
        return Array.from(new Uint8Array(digest))
            .map((b) => b.toString(16).padStart(2, '0'))
            .join('');
    }

    async function loadSponsorSegments(videoId) {
        if (!cfg.enabled || !cfg.sponsorblock_enabled || !videoId) {
            currentSegments = [];
            return;
        }
        if (sbCache.has(videoId)) {
            currentSegments = sbCache.get(videoId);
            return;
        }
        try {
            const hash = await sha256Hex(videoId);
            const prefix = hash.slice(0, 4);
            const cats = encodeURIComponent(JSON.stringify(cfg.sponsorblock_categories || DEFAULT_CFG.sponsorblock_categories));
            const ctrl = new AbortController();
            const timer = setTimeout(() => ctrl.abort(), 4000);
            const resp = await window.fetch(`https://sponsor.ajay.app/api/skipSegments/${prefix}?categories=${cats}`, { signal: ctrl.signal });
            clearTimeout(timer);
            if (!resp.ok) {
                sbCache.set(videoId, []);
                currentSegments = [];
                return;
            }
            const data = await resp.json();
            const entry = Array.isArray(data) ? data.find((x) => x.videoID === videoId) : null;
            const segs = entry && Array.isArray(entry.segments) ? entry.segments : [];
            sbCache.set(videoId, segs);
            if (currentVideoId === videoId) {
                currentSegments = segs;
            }
        } catch (_) {
            currentSegments = [];
        }
    }

    function attachSponsorTimeHook() {
        const video = document.querySelector('.html5-video-player video');
        if (!video || video.__pYTBSbHooked) return;
        video.__pYTBSbHooked = true;
        video.addEventListener('timeupdate', () => {
            if (!cfg.enabled || !cfg.sponsorblock_enabled || currentSegments.length === 0) return;
            const player = video.closest('.html5-video-player');
            if (player && (player.classList.contains('ad-showing') || player.classList.contains('ytp-live'))) {
                return;
            }
            const t = video.currentTime;
            for (let i = 0; i < currentSegments.length; i++) {
                const seg = currentSegments[i]?.segment;
                if (!Array.isArray(seg) || seg.length < 2) continue;
                const [start, end] = seg;
                if (t >= start && t < end - 0.35) {
                    video.currentTime = end;
                    notifyStat('sb');
                    break;
                }
            }
        });
    }

    function syncVideoContext() {
        const vid = getVideoIdFromUrl();
        if (vid && vid !== currentVideoId) {
            currentVideoId = vid;
            resumeAttempts = 0;
            loadSponsorSegments(vid);
        }
        if (cfg.mode === 'embed' && vid) {
            swapToEmbedFallback(vid);
        }
        attachSponsorTimeHook();
    }

    function runDomPass() {
        domPassTimer = null;
        injectStyle();
        handlePlayerAds();
        clearEnforcementDialogs();
        syncVideoContext();
        updateBadge();
    }

    function scheduleDomPass() {
        if (domPassTimer !== null) return;
        domPassTimer = window.setTimeout(runDomPass, DOM_PASS_DEBOUNCE_MS);
    }

    function attachObservers() {
        if (observerAttached || !document.documentElement) return;
        observerAttached = true;

        const observer = new MutationObserver((mutations) => {
            for (let i = 0; i < mutations.length; i++) {
                const target = mutations[i].target;
                if (target instanceof Element && target.classList.contains('html5-video-player')) {
                    runDomPass();
                    return;
                }
            }
            scheduleDomPass();
        });

        observer.observe(document.documentElement, {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: ['class']
        });

        window.addEventListener('yt-navigate-finish', () => {
            resumeAttempts = 0;
            runDomPass();
        });
    }

    window.addEventListener('message', (ev) => {
        if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
        if (ev.data.type === 'pYTB_CONFIG_UPDATE' && ev.data.config) {
            cfg = Object.assign({}, DEFAULT_CFG, ev.data.config);
            runDomPass();
        }
    });

    installStealthHooks();
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => {
            attachObservers();
            runDomPass();
        }, { once: true });
    } else {
        attachObservers();
        runDomPass();
    }
})();
"#;

pub fn build_userscript_js(cfg: &PytbConfig) -> String {
    let cfg_json = serde_json::to_string(cfg).unwrap_or_else(|_| "{}".to_string());
    format!(
        r#"// ==UserScript==
// @name         pYTB-adblock — YouTube Total AdBlocker
// @namespace    https://github.com/989tqT/plugxel
// @version      1.0.0
// @description  Stealth multi-layer YouTube adblock, SABR/SSAI neutralizer, decoy probe shield, and SponsorBlock k-anonymity engine
// @author       plugxel
// @match        *://www.youtube.com/*
// @match        *://m.youtube.com/*
// @match        *://music.youtube.com/*
// @match        *://www.youtube-nocookie.com/*
// @run-at       document-start
// @grant        none
// ==/UserScript==

window.__pYTB_CONFIG__ = {};
{}
"#,
        cfg_json, PYTB_CORE_JS
    )
}

pub fn export_browser_kit(out_dir: &Path, cfg: &PytbConfig) -> Result<(), String> {
    let ext_dir = out_dir.join("ext");
    fs::create_dir_all(&ext_dir).map_err(|e| format!("create ext dir failed: {}", e))?;

    fs::write(out_dir.join("pYTB-adblock.user.js"), build_userscript_js(cfg))
        .map_err(|e| format!("write userscript failed: {}", e))?;

    let manifest = r#"{
  "manifest_version": 3,
  "name": "pYTB-adblock — YouTube Total AdBlocker",
  "version": "1.0.0",
  "description": "Stealth multi-layer YouTube adblock, SABR/SSAI neutralizer, telemetry probe shield & SponsorBlock.",
  "permissions": ["declarativeNetRequest", "storage", "scripting"],
  "host_permissions": [
    "*://*.youtube.com/*",
    "*://*.youtube-nocookie.com/*",
    "*://youtubei.googleapis.com/*",
    "*://*.googlevideo.com/*",
    "*://*.doubleclick.net/*",
    "*://*.googlesyndication.com/*",
    "https://sponsor.ajay.app/*"
  ],
  "browser_specific_settings": {
    "gecko": {
      "id": "pYTB-adblock@plugxel.local",
      "strict_min_version": "121.0"
    }
  },
  "background": {
    "service_worker": "background.js",
    "scripts": ["background.js"]
  },
  "declarative_net_request": {
    "rule_resources": [
      {
        "id": "pYTB_rules",
        "enabled": true,
        "path": "rules.json"
      }
    ]
  },
  "content_scripts": [
    {
      "matches": [
        "*://www.youtube.com/*",
        "*://m.youtube.com/*",
        "*://music.youtube.com/*",
        "*://www.youtube-nocookie.com/*"
      ],
      "js": ["main.js"],
      "run_at": "document_start",
      "world": "MAIN"
    },
    {
      "matches": [
        "*://www.youtube.com/*",
        "*://m.youtube.com/*",
        "*://music.youtube.com/*",
        "*://www.youtube-nocookie.com/*"
      ],
      "js": ["isolated.js"],
      "run_at": "document_start",
      "world": "ISOLATED"
    }
  ],
  "action": {
    "default_popup": "popup.html",
    "default_title": "pYTB-adblock"
  }
}
"#;
    fs::write(ext_dir.join("manifest.json"), manifest)
        .map_err(|e| format!("write manifest.json failed: {}", e))?;

    let rules_json = r#"[
  {
    "id": 1,
    "priority": 1,
    "action": {
      "type": "modifyHeaders",
      "responseHeaders": [
        { "header": "alt-svc", "operation": "remove" }
      ]
    },
    "condition": {
      "urlFilter": "youtube.com",
      "resourceTypes": ["main_frame", "sub_frame", "xmlhttprequest"]
    }
  },
  {
    "id": 2,
    "priority": 2,
    "action": { "type": "block" },
    "condition": {
      "urlFilter": "||doubleclick.net^",
      "resourceTypes": ["xmlhttprequest", "ping", "image", "sub_frame"]
    }
  },
  {
    "id": 3,
    "priority": 2,
    "action": { "type": "block" },
    "condition": {
      "urlFilter": "||pagead2.googlesyndication.com^",
      "resourceTypes": ["xmlhttprequest", "ping", "image", "sub_frame"]
    }
  },
  {
    "id": 4,
    "priority": 2,
    "action": { "type": "block" },
    "condition": {
      "urlFilter": "||adservice.google.com^",
      "resourceTypes": ["xmlhttprequest", "ping", "image"]
    }
  }
]
"#;
    fs::write(ext_dir.join("rules.json"), rules_json)
        .map_err(|e| format!("write rules.json failed: {}", e))?;

    let background_js = format!(
        r#"const api = typeof browser !== 'undefined' ? browser : chrome;
const BRIDGE_BASE = 'http://127.0.0.1:{}';
let cachedConfig = null;

async function syncFromPlugxelBridge() {{
  try {{
    const resp = await fetch(`${{BRIDGE_BASE}}/config.json`, {{ cache: 'no-store' }});
    if (resp.ok) {{
      cachedConfig = await resp.json();
      await api.storage.local.set({{ pYTBConfig: cachedConfig }});
    }}
  }} catch (_) {{}}
}}

api.runtime.onInstalled.addListener(() => {{ syncFromPlugxelBridge(); }});
api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {{
  if (msg && msg.type === 'GET_CONFIG') {{
    api.storage.local.get(['pYTBConfig']).then((res) => {{
      sendResponse({{ config: res.pYTBConfig || cachedConfig }});
    }});
    return true;
  }}
  if (msg && msg.type === 'REPORT_STAT') {{
    fetch(`${{BRIDGE_BASE}}/stats/bump`, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ kind: msg.kind }})
    }}).catch(() => {{}});
  }}
}});
"#,
        cfg.proxy_port
    );
    fs::write(ext_dir.join("background.js"), background_js)
        .map_err(|e| format!("write background.js failed: {}", e))?;

    let isolated_js = r#"const api = typeof browser !== 'undefined' ? browser : chrome;
api.runtime.sendMessage({ type: 'GET_CONFIG' }, (resp) => {
  if (resp && resp.config) {
    window.postMessage({ type: 'pYTB_CONFIG_UPDATE', config: resp.config }, '*');
  }
});
window.addEventListener('message', (ev) => {
  if (ev.source === window && ev.data && ev.data.type === 'pYTB_STAT') {
    api.runtime.sendMessage({ type: 'REPORT_STAT', kind: ev.data.kind });
  }
});
"#;
    fs::write(ext_dir.join("isolated.js"), isolated_js)
        .map_err(|e| format!("write isolated.js failed: {}", e))?;

    fs::write(ext_dir.join("main.js"), PYTB_CORE_JS)
        .map_err(|e| format!("write main.js failed: {}", e))?;

    let popup_html = r#"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  body { width: 260px; margin: 0; padding: 12px; background: #0f1218; color: #e5e7eb; font: 12px/1.4 system-ui, sans-serif; }
  h3 { margin: 0 0 8px; color: #9ef0a5; font-size: 13px; }
  .row { display: flex; justify-content: space-between; margin: 4px 0; }
  button { width: 100%; margin-top: 8px; padding: 6px; border: 1px solid #34d399; border-radius: 6px; background: #14221d; color: #9ef0a5; cursor: pointer; }
</style>
</head>
<body>
  <h3>pYTB-adblock v1.0.0</h3>
  <div id="status">Loading state...</div>
  <button id="toggle">Toggle Blocking</button>
  <script src="popup.js"></script>
</body>
</html>
"#;
    fs::write(ext_dir.join("popup.html"), popup_html)
        .map_err(|e| format!("write popup.html failed: {}", e))?;

    let popup_js = r#"const api = typeof browser !== 'undefined' ? browser : chrome;
async function render() {
  const res = await api.storage.local.get(['pYTBConfig']);
  const c = res.pYTBConfig || { enabled: true, mode: 'wire+js', sponsorblock_enabled: true };
  document.getElementById('status').innerHTML =
    `<div class="row"><span>State</span><strong>${c.enabled ? 'ACTIVE' : 'PAUSED'}</strong></div>` +
    `<div class="row"><span>Mode</span><strong>${c.mode}</strong></div>` +
    `<div class="row"><span>SponsorBlock</span><strong>${c.sponsorblock_enabled ? 'ON' : 'OFF'}</strong></div>`;
  document.getElementById('toggle').onclick = async () => {
    c.enabled = !c.enabled;
    await api.storage.local.set({ pYTBConfig: c });
    const tabs = await api.tabs.query({ active: true, currentWindow: true });
    if (tabs[0]) api.tabs.reload(tabs[0].id);
    render();
  };
}
render();
"#;
    fs::write(ext_dir.join("popup.js"), popup_js)
        .map_err(|e| format!("write popup.js failed: {}", e))?;

    Ok(())
}
