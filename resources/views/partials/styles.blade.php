<style>
    /*
     * Design tokens. Light by default, dark when the OS asks for it, and a
     * manual override through <html data-theme="light|dark"> (theme toggle).
     */
    :root {
        --bg: #f6f7f9; --surface: #ffffff; --surface-2: #f2f4f7; --surface-3: #e9ecf1; --border: #e4e7ec; --border-strong: #d0d5dd;
        --text: #101828; --muted: #5b6474; --faint: #8b93a1;
        --accent: #0d9488; --accent-strong: #0f766e; --accent-ink: #ffffff; --accent-soft: #e0f5f2; --accent-ring: rgba(13, 148, 136, .22);
        --danger: #c0352b; --danger-soft: #fdecea;
        --warn: #b45309; --warn-soft: #fdf1dc;
        --ok: #0a7a4f; --ok-soft: #e1f6ec;
        --info: #1d5fd1; --info-soft: #e3eefd;
        --violet: #6d45c9; --violet-soft: #efeafd;
        --chart-blocked: #14b8a6; --chart-logged: #f59e0b;
        --radius: 14px; --radius-sm: 9px;
        --shadow: 0 1px 2px rgba(16, 24, 40, .04), 0 1px 3px rgba(16, 24, 40, .06);
        --shadow-lg: 0 12px 32px -12px rgba(16, 24, 40, .18);
        --hero: linear-gradient(135deg, #e6f7f4 0%, #f3f8ff 60%, #ffffff 100%);
        color-scheme: light;
    }
    :root[data-theme="dark"] {
        --bg: #0b0d12; --surface: #12151c; --surface-2: #181c25; --surface-3: #202533; --border: #232836; --border-strong: #2e3546;
        --text: #e8eaf0; --muted: #a0a8b8; --faint: #6f7889;
        --accent: #2dd4bf; --accent-strong: #5eead4; --accent-ink: #04231f; --accent-soft: rgba(45, 212, 191, .12); --accent-ring: rgba(45, 212, 191, .3);
        --danger: #f87171; --danger-soft: rgba(248, 113, 113, .13);
        --warn: #fbbf24; --warn-soft: rgba(251, 191, 36, .13);
        --ok: #4ade80; --ok-soft: rgba(74, 222, 128, .12);
        --info: #60a5fa; --info-soft: rgba(96, 165, 250, .13);
        --violet: #a78bfa; --violet-soft: rgba(167, 139, 250, .14);
        --chart-blocked: #2dd4bf; --chart-logged: #fbbf24;
        --shadow: 0 0 0 1px rgba(255, 255, 255, .02);
        --shadow-lg: 0 16px 40px -12px rgba(0, 0, 0, .6);
        --hero: linear-gradient(135deg, rgba(45, 212, 191, .14) 0%, rgba(96, 165, 250, .07) 55%, rgba(18, 21, 28, 0) 100%);
        color-scheme: dark;
    }
    @media (prefers-color-scheme: dark) {
        :root:not([data-theme="light"]) {
            --bg: #0b0d12; --surface: #12151c; --surface-2: #181c25; --surface-3: #202533; --border: #232836; --border-strong: #2e3546;
            --text: #e8eaf0; --muted: #a0a8b8; --faint: #6f7889;
            --accent: #2dd4bf; --accent-strong: #5eead4; --accent-ink: #04231f; --accent-soft: rgba(45, 212, 191, .12); --accent-ring: rgba(45, 212, 191, .3);
            --danger: #f87171; --danger-soft: rgba(248, 113, 113, .13);
            --warn: #fbbf24; --warn-soft: rgba(251, 191, 36, .13);
            --ok: #4ade80; --ok-soft: rgba(74, 222, 128, .12);
            --info: #60a5fa; --info-soft: rgba(96, 165, 250, .13);
            --violet: #a78bfa; --violet-soft: rgba(167, 139, 250, .14);
            --chart-blocked: #2dd4bf; --chart-logged: #fbbf24;
            --shadow: 0 0 0 1px rgba(255, 255, 255, .02);
            --shadow-lg: 0 16px 40px -12px rgba(0, 0, 0, .6);
            --hero: linear-gradient(135deg, rgba(45, 212, 191, .14) 0%, rgba(96, 165, 250, .07) 55%, rgba(18, 21, 28, 0) 100%);
            color-scheme: dark;
        }
    }

    * { box-sizing: border-box; }
    html { -webkit-text-size-adjust: 100%; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.55 "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; -webkit-font-smoothing: antialiased; font-feature-settings: "cv11", "ss01"; }
    a { color: var(--accent-strong); text-decoration: none; }
    a:hover { text-decoration: underline; text-underline-offset: 3px; }
    :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 6px; }
    code, .mono { font-family: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
    code { background: var(--surface-2); border: 1px solid var(--border); padding: 1px 6px; border-radius: 6px; }
    h1 { font-size: 24px; line-height: 1.25; margin: 0; letter-spacing: -.02em; font-weight: 680; }
    h2 { font-size: 15px; margin: 0 0 12px; letter-spacing: -.01em; font-weight: 640; }
    h3 { font-size: 13px; margin: 0; }
    .icon { flex: 0 0 auto; display: block; }

    /* ---------- App shell: sidebar + content ---------- */
    .shell { display: grid; grid-template-columns: 248px minmax(0, 1fr); min-height: 100vh; background: linear-gradient(to right, var(--surface) 247px, var(--border) 247px 248px, transparent 248px); }
    .sidebar { position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column; gap: 20px; padding: 20px 14px; background: var(--surface); border-right: 1px solid var(--border); }
    .brand { display: flex; align-items: center; gap: 10px; padding: 4px 8px; color: var(--text); font-weight: 700; font-size: 15.5px; letter-spacing: -.01em; }
    .brand:hover { text-decoration: none; }
    .brand-mark { display: grid; place-items: center; width: 34px; height: 34px; border-radius: 10px; color: #fff; background: linear-gradient(135deg, #14b8a6, #0f766e); box-shadow: 0 6px 16px -6px rgba(13, 148, 136, .7); }
    .brand small { display: block; font-size: 11.5px; font-weight: 500; color: var(--faint); letter-spacing: 0; }
    .nav { display: flex; flex-direction: column; gap: 2px; }
    .nav-label { font-size: 11px; font-weight: 650; text-transform: uppercase; letter-spacing: .06em; color: var(--faint); padding: 0 10px 6px; }
    .nav a { position: relative; display: flex; align-items: center; gap: 10px; color: var(--muted); padding: 8px 10px; border-radius: var(--radius-sm); font-weight: 550; white-space: nowrap; transition: background .12s, color .12s; }
    .nav a:hover { background: var(--surface-2); color: var(--text); text-decoration: none; }
    .nav a.active { background: var(--accent-soft); color: var(--accent-strong); }
    .nav a.active::before { content: ""; position: absolute; left: -14px; top: 8px; bottom: 8px; width: 3px; border-radius: 0 3px 3px 0; background: var(--accent); }
    .sidebar-foot { margin-top: auto; display: flex; flex-direction: column; gap: 10px; }
    .status-card { border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 12px; background: var(--surface-2); }
    .status-card .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .status-card p { margin: 6px 0 0; font-size: 12px; color: var(--muted); }
    .theme-switch { display: flex; gap: 2px; padding: 3px; border: 1px solid var(--border); border-radius: 10px; background: var(--surface-2); }
    .theme-switch button { flex: 1; display: grid; place-items: center; padding: 5px 0; border: 0; border-radius: 7px; background: none; color: var(--faint); cursor: pointer; }
    .theme-switch button:hover { color: var(--text); }
    .theme-switch button[aria-pressed="true"] { background: var(--surface); color: var(--text); box-shadow: var(--shadow); }
    .content { min-width: 0; display: flex; flex-direction: column; }
    .container { width: 100%; max-width: 1240px; margin: 0 auto; padding: 0 32px; }
    .footer { color: var(--faint); font-size: 12px; padding-top: 28px; padding-bottom: 28px; margin-top: auto; }

    @media (max-width: 960px) {
        .shell { grid-template-columns: minmax(0, 1fr); background: none; }
        .sidebar { position: sticky; z-index: 20; height: auto; flex-direction: row; align-items: center; flex-wrap: wrap; gap: 10px 16px; padding: 10px 16px; border-right: 0; border-bottom: 1px solid var(--border); }
        .brand small, .nav-label, .status-card p { display: none; }
        .nav { flex-direction: row; order: 3; width: 100%; overflow-x: auto; }
        .nav a.active::before { display: none; }
        .sidebar-foot { margin: 0 0 0 auto; flex-direction: row; align-items: center; }
        .status-card { padding: 4px 8px; background: none; }
        .container { padding: 0 16px; }
    }

    /* ---------- Page structure ---------- */
    .page-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; margin: 32px 0 22px; flex-wrap: wrap; }
    .page-head p { margin: 6px 0 0; color: var(--muted); max-width: 70ch; }
    .eyebrow { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; font-weight: 600; color: var(--muted); margin-bottom: 6px; }
    .eyebrow:hover { color: var(--text); text-decoration: none; }

    .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); padding: 20px; min-width: 0; }
    .card + .card { margin-top: 16px; }
    .grid > .card + .card { margin-top: 0; }
    .card-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 14px; }
    .card-head h2 { margin: 0; }
    .card-head .sub { color: var(--faint); font-size: 12.5px; }
    .card-flush { padding: 0; overflow: hidden; }
    .card-flush .card-head { padding: 18px 20px 0; }
    .link-arrow { display: inline-flex; align-items: center; gap: 4px; font-weight: 550; font-size: 13px; }

    .grid { display: grid; gap: 16px; }
    .grid-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); align-items: start; }
    .grid-3-1 { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); align-items: start; }
    .grid-2.stretch, .grid-3-1.stretch { align-items: stretch; }
    @media (max-width: 1100px) { .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    @media (max-width: 900px) { .grid-2, .grid-3-1 { grid-template-columns: minmax(0, 1fr); } }
    @media (max-width: 520px) { .grid-4 { gap: 10px; } .grid-4 .card { padding: 14px; } .stat-value { font-size: 24px; } }
    .mt { margin-top: 16px; }

    /* ---------- Overview ---------- */
    .hero { position: relative; overflow: hidden; display: flex; align-items: center; gap: 20px; flex-wrap: wrap; padding: 22px 24px; background: var(--hero), var(--surface); }
    .hero-icon { display: grid; place-items: center; width: 56px; height: 56px; border-radius: 16px; color: #fff; background: linear-gradient(135deg, #14b8a6, #0f766e); box-shadow: 0 10px 24px -10px rgba(13, 148, 136, .8); }
    .hero-icon.warn { background: linear-gradient(135deg, #f59e0b, #b45309); box-shadow: 0 10px 24px -10px rgba(180, 83, 9, .7); }
    .hero-icon.off { background: linear-gradient(135deg, #f87171, #b91c1c); box-shadow: 0 10px 24px -10px rgba(185, 28, 28, .7); }
    .hero-body { flex: 1 1 320px; min-width: 0; }
    .hero-body h2 { font-size: 18px; margin: 0 0 2px; }
    .hero-body p { margin: 0; color: var(--muted); }
    .coverage { flex: 0 1 300px; min-width: 220px; }
    .coverage .row { display: flex; justify-content: space-between; font-size: 12.5px; color: var(--muted); margin-bottom: 6px; }
    .coverage .row strong { color: var(--text); font-variant-numeric: tabular-nums; }
    .meter { height: 8px; border-radius: 999px; background: var(--surface-3); overflow: hidden; }
    .meter > span { display: block; height: 100%; border-radius: inherit; background: linear-gradient(90deg, #14b8a6, #0d9488); }
    .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
    .chip { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; padding: 3px 9px; border-radius: 999px; background: var(--surface); border: 1px solid var(--border); color: var(--muted); }
    .chip .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--faint); }

    .stat { display: flex; flex-direction: column; gap: 2px; }
    .stat-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .stat-icon { display: grid; place-items: center; width: 34px; height: 34px; border-radius: 10px; }
    .tone-accent { background: var(--accent-soft); color: var(--accent-strong); }
    .tone-danger { background: var(--danger-soft); color: var(--danger); }
    .tone-violet { background: var(--violet-soft); color: var(--violet); }
    .tone-ok { background: var(--ok-soft); color: var(--ok); }
    .tone-info { background: var(--info-soft); color: var(--info); }
    .tone-warn { background: var(--warn-soft); color: var(--warn); }
    .tone-neutral { background: var(--surface-2); color: var(--muted); }
    .stat-label { color: var(--muted); font-size: 13px; font-weight: 550; }
    .stat-value { font-size: 30px; font-weight: 700; letter-spacing: -.03em; line-height: 1.15; margin-top: 10px; font-variant-numeric: tabular-nums; }
    .stat-sub { color: var(--faint); font-size: 12.5px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .delta { display: inline-flex; align-items: center; gap: 2px; font-weight: 650; font-size: 12px; padding: 1px 6px; border-radius: 6px; }
    .delta.up { background: var(--danger-soft); color: var(--danger); }
    .delta.down { background: var(--ok-soft); color: var(--ok); }
    .delta.flat { background: var(--surface-2); color: var(--muted); }

    .legend { display: flex; gap: 14px; font-size: 12.5px; color: var(--muted); }
    .legend span { display: inline-flex; align-items: center; gap: 6px; }
    .legend i { width: 9px; height: 9px; border-radius: 3px; display: inline-block; }
    .chart-card { display: flex; flex-direction: column; }
    .chart { position: relative; display: grid; grid-template-columns: 34px minmax(0, 1fr); gap: 8px; height: 220px; }
    .chart-card .chart { flex: 1 1 auto; height: auto; min-height: 220px; max-height: 340px; }
    .chart-y { display: flex; flex-direction: column; justify-content: space-between; text-align: right; font-size: 11px; color: var(--faint); padding-bottom: 22px; font-variant-numeric: tabular-nums; transform: translateY(-6px); }
    .chart-plot { position: relative; display: flex; align-items: stretch; gap: 6px; padding-bottom: 22px; }
    .chart-plot::before { content: ""; position: absolute; inset: 0 0 22px 0; background: repeating-linear-gradient(to bottom, var(--border) 0 1px, transparent 1px calc(25% - .25px)); opacity: .8; pointer-events: none; }
    .chart .col { position: relative; flex: 1; display: flex; flex-direction: column; justify-content: flex-end; align-items: center; min-width: 0; }
    .chart .stack { width: 100%; max-width: 28px; display: flex; flex-direction: column; justify-content: flex-end; border-radius: 6px 6px 2px 2px; overflow: hidden; transition: filter .12s; }
    .chart .seg-blocked { background: var(--chart-blocked); }
    .chart .seg-logged { background: var(--chart-logged); }
    .chart .stack.zero { height: 2px; background: var(--surface-3); border-radius: 2px; }
    .chart .lbl { position: absolute; bottom: -20px; font-size: 11px; color: var(--faint); white-space: nowrap; }
    .chart .col.today .lbl { color: var(--text); font-weight: 650; }
    .chart .tip { position: absolute; bottom: calc(100% + 6px); left: 50%; transform: translate(-50%, 4px); opacity: 0; pointer-events: none; z-index: 2; background: var(--text); color: var(--bg); font-size: 12px; line-height: 1.4; padding: 6px 9px; border-radius: 8px; white-space: nowrap; transition: opacity .12s, transform .12s; box-shadow: var(--shadow-lg); }
    .chart .col:hover .tip, .chart .col:focus-within .tip { opacity: 1; transform: translate(-50%, 0); }
    .chart .col:nth-child(-n+3) .tip { left: 0; transform: translate(0, 4px); }
    .chart .col:nth-last-child(-n+3) .tip { left: auto; right: 0; transform: translate(0, 4px); }
    .chart .col:nth-child(-n+3):hover .tip, .chart .col:nth-child(-n+3):focus-within .tip,
    .chart .col:nth-last-child(-n+3):hover .tip, .chart .col:nth-last-child(-n+3):focus-within .tip { transform: translate(0, 0); }
    .feeds-table { border: 1px solid var(--border); border-radius: var(--radius-sm); }
    .feeds-table th { border-top: 0; }
    @media (max-width: 640px) { .chart .col:nth-child(even):not(.today) .lbl, .chart .col:nth-last-child(2) .lbl { visibility: hidden; } }
    .chart .col:hover .stack { filter: brightness(1.08) saturate(1.1); }

    .breakdown { display: flex; flex-direction: column; gap: 12px; }
    .breakdown .item .row { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; font-size: 13px; margin-bottom: 5px; }
    .breakdown .item .row b { font-variant-numeric: tabular-nums; font-weight: 650; }
    .breakdown .item .row .pct { color: var(--faint); font-weight: 500; margin-left: 6px; font-size: 12px; }
    .track { height: 6px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }
    .track .fill { height: 100%; border-radius: 999px; background: var(--accent); }
    .fill-danger { background: var(--danger) !important; } .fill-warn { background: var(--warn) !important; } .fill-violet { background: var(--violet) !important; }
    .fill-info { background: var(--info) !important; } .fill-neutral { background: var(--faint) !important; } .fill-ok { background: var(--ok) !important; }

    .feed { list-style: none; margin: 0; padding: 0; }
    .feed li { display: grid; grid-template-columns: 32px minmax(0, 1fr) auto; gap: 12px; align-items: center; padding: 11px 20px; border-top: 1px solid var(--border); }
    .feed li:hover { background: var(--surface-2); }
    .feed .ficon { display: grid; place-items: center; width: 32px; height: 32px; border-radius: 9px; }
    .feed .title { font-weight: 560; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--text); display: block; }
    .feed .meta { font-size: 12.5px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .feed .when { font-size: 12px; color: var(--faint); white-space: nowrap; text-align: right; }

    .guard-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 4px 16px; }
    .guard { display: flex; align-items: center; gap: 10px; padding: 7px 2px; border-bottom: 1px dashed var(--border); font-size: 13px; }
    .guard .dot { width: 8px; height: 8px; border-radius: 50%; flex: 0 0 auto; background: var(--faint); box-shadow: 0 0 0 3px var(--surface-2); }
    .guard .dot.on { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
    .guard .state { margin-left: auto; font-size: 12px; color: var(--faint); }
    .guard.on .state { color: var(--ok); font-weight: 600; }
    details.more summary { cursor: pointer; list-style: none; display: inline-flex; align-items: center; gap: 6px; font-weight: 600; font-size: 13px; color: var(--accent-strong); }
    details.more summary::-webkit-details-marker { display: none; }
    details.more summary::after { content: "▾"; font-size: 11px; transition: transform .15s; }
    details.more[open] summary::after { transform: rotate(180deg); }
    details.more[open] .guard-list { margin-top: 12px; }

    .ip-cell { display: flex; align-items: center; gap: 10px; }
    .avatar { display: grid; place-items: center; width: 28px; height: 28px; border-radius: 8px; background: var(--surface-2); color: var(--muted); font-size: 11px; font-weight: 700; flex: 0 0 auto; }
    .mini-bar { display: flex; align-items: center; gap: 8px; }
    .mini-bar .track { width: 64px; flex: 0 0 auto; }

    /* ---------- Tables ---------- */
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: separate; border-spacing: 0; }
    th, td { text-align: left; padding: 11px 20px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    th { font-size: 11.5px; font-weight: 650; text-transform: uppercase; letter-spacing: .04em; color: var(--faint); background: var(--surface-2); white-space: nowrap; border-top: 1px solid var(--border); }
    tbody tr:last-child td { border-bottom: 0; }
    tbody tr { transition: background .1s; }
    tbody tr:hover td { background: var(--surface-2); }
    td.truncate { max-width: 280px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    td.req .mono { color: var(--muted); }
    .method { display: inline-block; min-width: 42px; font: 700 10.5px/1.8 ui-monospace, "SF Mono", Menlo, monospace; letter-spacing: .03em; color: var(--muted); background: var(--surface-2); border: 1px solid var(--border); border-radius: 5px; padding: 0 5px; text-align: center; margin-right: 4px; }
    .row-link { color: var(--text); font-weight: 520; }
    .row-link:hover { color: var(--accent-strong); }
    td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
    .empty { padding: 44px 20px; text-align: center; color: var(--muted); }
    .empty .icon { margin: 0 auto 10px; color: var(--faint); }
    .empty strong { display: block; color: var(--text); margin-bottom: 2px; }

    /* ---------- Badges & pills ---------- */
    .badge { display: inline-flex; align-items: center; gap: 5px; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; line-height: 1.6; }
    .badge::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor; opacity: .85; }
    .badge-danger { background: var(--danger-soft); color: var(--danger); }
    .badge-warn { background: var(--warn-soft); color: var(--warn); }
    .badge-ok { background: var(--ok-soft); color: var(--ok); }
    .badge-info { background: var(--info-soft); color: var(--info); }
    .badge-violet { background: var(--violet-soft); color: var(--violet); }
    .badge-neutral { background: var(--surface-2); color: var(--muted); box-shadow: inset 0 0 0 1px var(--border); }

    .pill { display: inline-flex; align-items: center; gap: 7px; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 650; white-space: nowrap; }
    .pill .dot { position: relative; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
    .pill-ok .dot::after { content: ""; position: absolute; inset: -3px; border-radius: 50%; border: 2px solid currentColor; opacity: 0; animation: fw-pulse 2s ease-out infinite; }
    @keyframes fw-pulse { 0% { transform: scale(.6); opacity: .7; } 100% { transform: scale(1.8); opacity: 0; } }
    @media (prefers-reduced-motion: reduce) { .pill-ok .dot::after { animation: none; } * { transition: none !important; } }
    .pill-ok { background: var(--ok-soft); color: var(--ok); }
    .pill-warn { background: var(--warn-soft); color: var(--warn); }
    .pill-off { background: var(--danger-soft); color: var(--danger); }

    /* ---------- Buttons & forms ---------- */
    .btn { display: inline-flex; align-items: center; justify-content: center; gap: 7px; padding: 8px 14px; border-radius: 10px; border: 1px solid var(--border-strong); background: var(--surface); color: var(--text); font: inherit; font-weight: 600; font-size: 13.5px; cursor: pointer; white-space: nowrap; box-shadow: 0 1px 2px rgba(16, 24, 40, .05); transition: background .12s, border-color .12s, filter .12s; }
    .btn:hover { background: var(--surface-2); text-decoration: none; }
    .btn-primary { background: var(--accent); border-color: transparent; color: var(--accent-ink); box-shadow: 0 1px 2px rgba(16, 24, 40, .1), inset 0 1px 0 rgba(255, 255, 255, .12); }
    .btn-primary:hover { background: var(--accent); filter: brightness(1.07); }
    .btn-danger { color: var(--danger); }
    .btn-danger:hover { background: var(--danger-soft); border-color: transparent; }
    .btn-sm { padding: 5px 10px; font-size: 12.5px; border-radius: 8px; }
    .btn[aria-disabled="true"] { opacity: .45; pointer-events: none; }
    .btn-link { border: 0; background: none; padding: 4px 8px; border-radius: 6px; color: var(--danger); cursor: pointer; font: inherit; font-weight: 600; font-size: 13px; }
    .btn-link:hover { background: var(--danger-soft); }
    .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    form.inline { display: inline; }
    .import-form { display: inline-flex; align-items: center; gap: 6px; padding: 4px 4px 4px 6px; border: 1px dashed var(--border-strong); border-radius: 10px; background: var(--surface); }

    label.field { display: block; }
    .field-label { display: block; font-weight: 600; font-size: 13px; margin-bottom: 6px; }
    .help { color: var(--muted); font-size: 12.5px; margin-top: 4px; }
    input[type=text], input[type=number], input[type=search], select, textarea { width: 100%; padding: 9px 12px; border: 1px solid var(--border-strong); border-radius: 10px; background: var(--surface); color: var(--text); font: inherit; transition: border-color .12s, box-shadow .12s; }
    select { appearance: none; padding-right: 32px; background-image: linear-gradient(45deg, transparent 50%, var(--muted) 50%), linear-gradient(135deg, var(--muted) 50%, transparent 50%); background-position: calc(100% - 17px) 55%, calc(100% - 12px) 55%; background-size: 5px 5px; background-repeat: no-repeat; }
    textarea { font-family: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; min-height: 110px; resize: vertical; }
    input:hover, select:hover, textarea:hover { border-color: var(--faint); }
    input:focus, select:focus, textarea:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 4px var(--accent-ring); }
    input[type=file] { font: inherit; font-size: 13px; color: var(--muted); max-width: 230px; }
    input[type=file]::file-selector-button { font: inherit; font-weight: 600; font-size: 12.5px; margin-right: 8px; padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border-strong); background: var(--surface-2); color: var(--text); cursor: pointer; }
    ::placeholder { color: var(--faint); }
    .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; }
    .filters { display: flex; gap: 12px; flex-wrap: wrap; align-items: flex-end; padding: 16px 20px; }
    .filters > * { flex: 1 1 160px; }
    .filters .actions { flex: 0 0 auto; }

    .toggle-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; padding: 14px 0; border-bottom: 1px solid var(--border); }
    .toggle-row:last-child { border-bottom: 0; }
    .toggle-row .t-title { font-weight: 600; }
    .switch { position: relative; flex: 0 0 auto; width: 40px; height: 24px; margin-top: 1px; }
    .switch input { position: absolute; opacity: 0; width: 100%; height: 100%; margin: 0; cursor: pointer; z-index: 1; }
    .switch .slider { position: absolute; inset: 0; background: var(--surface-3); border-radius: 999px; transition: background .15s; box-shadow: inset 0 0 0 1px var(--border); }
    .switch .slider::after { content: ""; position: absolute; width: 18px; height: 18px; left: 3px; top: 3px; background: #fff; border-radius: 50%; transition: transform .18s cubic-bezier(.3, .7, .4, 1); box-shadow: 0 1px 3px rgba(0, 0, 0, .25); }
    .switch input:checked + .slider { background: var(--accent); box-shadow: none; }
    .switch input:checked + .slider::after { transform: translateX(16px); }
    .switch input:focus-visible + .slider { outline: 2px solid var(--accent); outline-offset: 2px; }

    /* ---------- Settings ---------- */
    .settings-layout { display: grid; grid-template-columns: 210px minmax(0, 1fr); gap: 28px; align-items: start; }
    .settings-nav { position: sticky; top: 24px; display: flex; flex-direction: column; gap: 1px; max-height: calc(100vh - 48px); overflow-y: auto; }
    .settings-nav a { color: var(--muted); padding: 6px 10px; border-radius: 8px; font-size: 13.5px; font-weight: 500; border-left: 2px solid transparent; }
    .settings-nav a:hover { background: var(--surface-2); color: var(--text); text-decoration: none; }
    .settings-nav a.active { color: var(--accent-strong); background: var(--accent-soft); font-weight: 600; }
    @media (max-width: 960px) { .settings-layout { grid-template-columns: minmax(0, 1fr); } .settings-nav { position: static; flex-direction: row; flex-wrap: wrap; max-height: none; } }
    section.card { scroll-margin-top: 24px; }
    section.card > h2 { font-size: 16px; }
    .section-desc { color: var(--muted); margin: -6px 0 12px; }
    .custom-dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: var(--accent); margin-left: 6px; vertical-align: middle; box-shadow: 0 0 0 3px var(--accent-soft); }
    .savebar { position: sticky; bottom: 16px; z-index: 5; background: color-mix(in srgb, var(--surface) 88%, transparent); backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; margin-top: 16px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; box-shadow: var(--shadow-lg); }

    .savebar.is-dirty { border-color: var(--accent); box-shadow: var(--shadow-lg), 0 0 0 4px var(--accent-ring); }
    .dirty-note { display: inline-flex; align-items: center; gap: 8px; font-weight: 600; color: var(--accent-strong); }
    .dirty-note[hidden], [data-idle][hidden] { display: none; }
    .dirty-note .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }

    .tabs { display: flex; gap: 4px; padding: 12px 16px 0; border-bottom: 1px solid var(--border); }
    .tabs a { display: inline-flex; align-items: center; gap: 6px; padding: 8px 12px 10px; color: var(--muted); border-bottom: 2px solid transparent; margin-bottom: -1px; font-weight: 600; }
    .tabs a:hover { text-decoration: none; color: var(--text); }
    .tabs a.active { color: var(--accent-strong); border-color: var(--accent); }
    .count { background: var(--surface-2); color: var(--muted); border-radius: 999px; padding: 0 8px; font-size: 11.5px; font-weight: 650; box-shadow: inset 0 0 0 1px var(--border); }
    .tabs a.active .count { background: var(--accent-soft); color: var(--accent-strong); box-shadow: none; }

    .flash { display: flex; gap: 10px; align-items: flex-start; margin-top: 24px; padding: 12px 16px; border-radius: var(--radius-sm); border: 1px solid transparent; font-weight: 500; }
    .flash ul { margin: 6px 0 0; padding-left: 18px; font-weight: 400; }
    .flash-ok { background: var(--ok-soft); color: var(--ok); }
    .flash-err { background: var(--danger-soft); color: var(--danger); }
    .banner { display: flex; gap: 10px; align-items: flex-start; padding: 12px 16px; border-radius: var(--radius-sm); background: var(--warn-soft); color: var(--warn); margin-bottom: 16px; }
    .banner a { color: inherit; text-decoration: underline; }

    .kv { display: grid; grid-template-columns: 130px minmax(0, 1fr); gap: 0; margin: 0; }
    .kv dt, .kv dd { padding: 9px 0; border-bottom: 1px solid var(--border); }
    .kv dt:last-of-type, .kv dd:last-of-type { border-bottom: 0; }
    .kv dt { color: var(--muted); font-size: 13px; }
    .kv dd { margin: 0; word-break: break-all; }
    pre.payload { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px; white-space: pre-wrap; word-break: break-all; margin: 0; max-height: 360px; overflow: auto; font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12.5px; color: var(--danger); }
    .muted { color: var(--muted); }
    .nowrap { white-space: nowrap; }
    .faint { color: var(--faint); }
    .pagination-wrap { padding: 12px 20px; border-top: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; font-size: 13px; }
</style>
