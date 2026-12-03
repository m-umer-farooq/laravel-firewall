<style>
    :root {
        --bg: #f6f7f9; --surface: #ffffff; --surface-2: #f1f3f6; --border: #e3e6eb;
        --text: #16191f; --muted: #5d6573; --faint: #8a919c;
        --accent: #0f766e; --accent-ink: #ffffff; --accent-soft: #ccfbf1;
        --danger: #b42318; --danger-soft: #fee4e2;
        --warn: #b54708; --warn-soft: #fef0c7;
        --ok: #067647; --ok-soft: #dcfae6;
        --info: #175cd3; --info-soft: #d1e9ff;
        --violet: #6941c6; --violet-soft: #ebe9fe;
        --radius: 10px; --shadow: 0 1px 2px rgba(16, 24, 40, .06);
        color-scheme: light;
    }
    @media (prefers-color-scheme: dark) {
        :root {
            --bg: #0f1115; --surface: #171a21; --surface-2: #1e222b; --border: #2a2f3a;
            --text: #e7e9ee; --muted: #a3aab6; --faint: #737b88;
            --accent: #2dd4bf; --accent-ink: #062925; --accent-soft: #123c38;
            --danger: #f97066; --danger-soft: #3a1a18;
            --warn: #fdb022; --warn-soft: #3a2a10;
            --ok: #47cd89; --ok-soft: #0f2e1f;
            --info: #53b1fd; --info-soft: #102a43;
            --violet: #a48afb; --violet-soft: #251d45;
            --shadow: none;
            color-scheme: dark;
        }
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; -webkit-font-smoothing: antialiased; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
    h1 { font-size: 22px; margin: 0; letter-spacing: -.01em; }
    h2 { font-size: 15px; margin: 0 0 12px; }
    h3 { font-size: 13px; margin: 0; }
    .container { max-width: 1200px; margin: 0 auto; padding: 0 16px; }

    .topbar { background: var(--surface); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 10; }
    .topbar-inner { max-width: 1200px; margin: 0 auto; padding: 0 16px; display: flex; align-items: center; gap: 24px; min-height: 56px; flex-wrap: wrap; }
    .brand { display: flex; align-items: center; gap: 8px; font-weight: 650; color: var(--text); font-size: 15px; }
    .brand svg { color: var(--accent); }
    .brand:hover { text-decoration: none; }
    .nav { display: flex; gap: 4px; flex: 1; overflow-x: auto; }
    .nav a { color: var(--muted); padding: 6px 10px; border-radius: 6px; font-weight: 500; white-space: nowrap; }
    .nav a:hover { background: var(--surface-2); text-decoration: none; color: var(--text); }
    .nav a.active { background: var(--accent-soft); color: var(--accent); }

    .pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
    .pill .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
    .pill-ok { background: var(--ok-soft); color: var(--ok); }
    .pill-warn { background: var(--warn-soft); color: var(--warn); }
    .pill-off { background: var(--danger-soft); color: var(--danger); }

    .page-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; margin: 28px 0 20px; flex-wrap: wrap; }
    .page-head p { margin: 4px 0 0; color: var(--muted); }

    .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); padding: 20px; min-width: 0; }
    .card + .card { margin-top: 16px; }
    .grid > .card + .card { margin-top: 0; }
    .card-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 12px; }
    .card-head h2 { margin: 0; }
    .card-flush { padding: 0; overflow: hidden; }
    .card-flush .card-head { padding: 16px 20px 0; }

    .grid { display: grid; gap: 16px; }
    .grid-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .grid-3-1 { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); }
    @media (max-width: 900px) { .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); } .grid-2, .grid-3-1 { grid-template-columns: minmax(0, 1fr); } }
    .mt { margin-top: 16px; }

    .stat-label { color: var(--muted); font-size: 12.5px; font-weight: 500; }
    .stat-value { font-size: 28px; font-weight: 650; letter-spacing: -.02em; margin-top: 4px; font-variant-numeric: tabular-nums; }
    .stat-sub { color: var(--faint); font-size: 12px; }

    .chart { display: flex; align-items: flex-end; gap: 6px; height: 150px; padding-top: 8px; }
    .chart .col { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: flex-end; height: 100%; gap: 6px; min-width: 0; }
    .chart .bar { width: 100%; max-width: 32px; background: var(--accent); border-radius: 4px 4px 0 0; min-height: 2px; opacity: .85; }
    .chart .bar.zero { background: var(--border); }
    .chart .lbl { font-size: 10.5px; color: var(--faint); white-space: nowrap; }
    .chart .col:hover .bar { opacity: 1; }

    .hbar { display: grid; grid-template-columns: 120px 1fr 44px; align-items: center; gap: 10px; padding: 5px 0; }
    .hbar .track { height: 8px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }
    .hbar .fill { height: 100%; background: var(--accent); border-radius: 999px; }
    .hbar .n { text-align: right; font-variant-numeric: tabular-nums; color: var(--muted); }

    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 10px 20px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    th { font-size: 12px; font-weight: 600; color: var(--muted); background: var(--surface-2); white-space: nowrap; }
    tbody tr:last-child td { border-bottom: 0; }
    tbody tr:hover td { background: var(--surface-2); }
    td.truncate { max-width: 320px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .empty { padding: 32px 20px; text-align: center; color: var(--muted); }

    .badge { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 12px; font-weight: 600; white-space: nowrap; }
    .badge-danger { background: var(--danger-soft); color: var(--danger); }
    .badge-warn { background: var(--warn-soft); color: var(--warn); }
    .badge-ok { background: var(--ok-soft); color: var(--ok); }
    .badge-info { background: var(--info-soft); color: var(--info); }
    .badge-violet { background: var(--violet-soft); color: var(--violet); }
    .badge-neutral { background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }

    .btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 7px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font: inherit; font-weight: 550; cursor: pointer; white-space: nowrap; }
    .btn:hover { background: var(--surface-2); text-decoration: none; }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }
    .btn-primary:hover { background: var(--accent); filter: brightness(1.08); }
    .btn-danger { color: var(--danger); }
    .btn-danger:hover { background: var(--danger-soft); }
    .btn-sm { padding: 4px 10px; font-size: 12.5px; border-radius: 6px; }
    .btn-link { border: 0; background: none; padding: 0; color: var(--danger); cursor: pointer; font: inherit; font-weight: 500; }
    .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    form.inline { display: inline; }

    label.field { display: block; }
    .field-label { display: block; font-weight: 600; font-size: 13px; margin-bottom: 6px; }
    .help { color: var(--muted); font-size: 12.5px; margin-top: 4px; }
    input[type=text], input[type=number], select, textarea { width: 100%; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--text); font: inherit; }
    textarea { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; min-height: 110px; resize: vertical; }
    input:focus, select:focus, textarea:focus { outline: 2px solid var(--accent); outline-offset: -1px; border-color: transparent; }
    .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; }
    .filters { display: flex; gap: 10px; flex-wrap: wrap; align-items: flex-end; padding: 16px 20px; border-bottom: 1px solid var(--border); }
    .filters > * { flex: 1 1 160px; }
    .filters .actions { flex: 0 0 auto; }

    .toggle-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; padding: 12px 0; border-bottom: 1px solid var(--border); }
    .toggle-row:last-child { border-bottom: 0; }
    .toggle-row .t-title { font-weight: 600; }
    .switch { position: relative; flex: 0 0 auto; width: 38px; height: 22px; margin-top: 1px; }
    .switch input { position: absolute; opacity: 0; width: 100%; height: 100%; margin: 0; cursor: pointer; z-index: 1; }
    .switch .slider { position: absolute; inset: 0; background: var(--border); border-radius: 999px; transition: background .15s; }
    .switch .slider::after { content: ""; position: absolute; width: 16px; height: 16px; left: 3px; top: 3px; background: #fff; border-radius: 50%; transition: transform .15s; box-shadow: 0 1px 2px rgba(0,0,0,.2); }
    .switch input:checked + .slider { background: var(--accent); }
    .switch input:checked + .slider::after { transform: translateX(16px); }
    .switch input:focus-visible + .slider { outline: 2px solid var(--accent); outline-offset: 2px; }

    .settings-layout { display: grid; grid-template-columns: 200px minmax(0, 1fr); gap: 24px; align-items: start; }
    .settings-nav { position: sticky; top: 76px; display: flex; flex-direction: column; gap: 2px; }
    .settings-nav a { color: var(--muted); padding: 6px 10px; border-radius: 6px; }
    .settings-nav a:hover { background: var(--surface-2); color: var(--text); text-decoration: none; }
    @media (max-width: 900px) { .settings-layout { grid-template-columns: minmax(0, 1fr); } .settings-nav { position: static; flex-direction: row; flex-wrap: wrap; } }
    .section-desc { color: var(--muted); margin: -6px 0 12px; }
    .custom-dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: var(--accent); margin-left: 6px; vertical-align: middle; }
    .savebar { position: sticky; bottom: 0; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; margin-top: 16px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; box-shadow: 0 -4px 16px rgba(0,0,0,.06); }

    .tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--border); padding: 0 20px; }
    .tabs a { padding: 10px 12px; color: var(--muted); border-bottom: 2px solid transparent; margin-bottom: -1px; font-weight: 550; }
    .tabs a:hover { text-decoration: none; color: var(--text); }
    .tabs a.active { color: var(--accent); border-color: var(--accent); }
    .count { background: var(--surface-2); color: var(--muted); border-radius: 999px; padding: 0 7px; font-size: 11.5px; margin-left: 4px; }

    .guard-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 8px; }
    .guard { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border: 1px solid var(--border); border-radius: 8px; }

    .flash { margin-top: 20px; padding: 12px 16px; border-radius: var(--radius); border: 1px solid; }
    .flash ul { margin: 6px 0 0; padding-left: 18px; }
    .flash-ok { background: var(--ok-soft); color: var(--ok); border-color: transparent; }
    .flash-err { background: var(--danger-soft); color: var(--danger); border-color: transparent; }
    .banner { padding: 12px 16px; border-radius: var(--radius); background: var(--warn-soft); color: var(--warn); margin-bottom: 16px; }

    .kv { display: grid; grid-template-columns: 140px minmax(0, 1fr); gap: 8px 16px; margin: 0; }
    .kv dt { color: var(--muted); }
    .kv dd { margin: 0; word-break: break-all; }
    pre.payload { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; white-space: pre-wrap; word-break: break-all; margin: 0; max-height: 360px; overflow: auto; }
    .muted { color: var(--muted); }
    .nowrap { white-space: nowrap; }
    .faint { color: var(--faint); }
    .pagination-wrap { padding: 12px 20px; border-top: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    .footer { color: var(--faint); font-size: 12px; padding-top: 32px; padding-bottom: 32px; }
</style>
