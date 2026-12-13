export const OFFICIAL_SITE_HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>nat4punch — 28 维 NAT4 激进打洞 & E2EE 多人 Mesh 虚拟局域网</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-2: #f1f5f9;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --accent: #2563eb;
      --accent-soft: rgba(37, 99, 235, 0.1);
      --green: #16a34a;
      --green-soft: rgba(22, 163, 74, 0.12);
      --amber: #d97706;
      --red: #dc2626;
      --purple: #7c3aed;
      --radius: 14px;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #090d16;
        --surface: #111827;
        --surface-2: #1e293b;
        --border: #263245;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #3b82f6;
        --accent-soft: rgba(59, 130, 246, 0.16);
        --green: #22c55e;
        --green-soft: rgba(34, 197, 94, 0.16);
        --amber: #f59e0b;
        --red: #f87171;
        --purple: #a78bfa;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .container { max-width: 1120px; margin: 0 auto; padding: 24px 18px 64px; }
    .nav {
      display: flex; align-items: center; justify-content: space-between;
      gap: 12px; flex-wrap: wrap; padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 20px; letter-spacing: -0.02em; }
    .brand-badge {
      font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px;
      background: var(--accent-soft); color: var(--accent);
    }
    .nav-links { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    .btn {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 8px 15px; border-radius: 10px; font-size: 13px; font-weight: 600;
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      cursor: pointer; transition: transform .12s ease, border-color .15s;
    }
    .btn:hover { text-decoration: none; border-color: var(--accent); transform: translateY(-1px); }
    .btn-primary { background: var(--accent); color: #fff; border-color: var(--accent); }
    .btn-primary:hover { opacity: 0.94; }

    .hero {
      padding: 36px 0 24px;
      display: grid; grid-template-columns: 1.25fr 1fr; gap: 24px; align-items: center;
    }
    @media (max-width: 820px) { .hero { grid-template-columns: 1fr; padding-top: 24px; } }
    .hero h1 { font-size: clamp(26px, 4vw, 40px); line-height: 1.18; margin: 0 0 12px; letter-spacing: -0.02em; }
    .hero p { margin: 0 0 18px; color: var(--muted); font-size: 15px; }
    .pills { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 20px; }
    .pill {
      font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px;
      background: var(--surface-2); border: 1px solid var(--border); color: var(--text);
    }
    .hero-rate-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 24px; box-shadow: 0 8px 30px rgba(0,0,0,0.05);
    }
    .big-rate { font-size: clamp(42px, 6vw, 58px); font-weight: 800; color: var(--green); line-height: 1.05; }
    .sub-label { font-size: 13px; color: var(--muted); margin-top: 4px; }
    .mini-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 18px; padding-top: 16px; border-top: 1px solid var(--border); }
    .mini-val { font-size: 18px; font-weight: 700; }
    .mini-lbl { font-size: 11px; color: var(--muted); }

    .section-title {
      font-size: 17px; font-weight: 700; margin: 28px 0 12px;
      display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    }
    .section-sub { font-size: 12px; font-weight: 500; color: var(--muted); }

    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
    @media (max-width: 820px) { .grid-2 { grid-template-columns: 1fr; } }

    .card {
      background: var(--surface); border: 1px solid var(--border);
      border-radius: var(--radius); padding: 18px 20px;
    }
    .bar-list { display: flex; flex-direction: column; gap: 11px; }
    .bar-row { display: flex; flex-direction: column; gap: 4px; }
    .bar-head { display: flex; justify-content: space-between; gap: 8px; font-size: 13px; }
    .bar-name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .bar-meta { color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; font-size: 12px; }
    .bar-track { height: 8px; border-radius: 999px; background: var(--surface-2); overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; background: var(--accent); transition: width .4s ease; }
    .bar-fill.green { background: var(--green); }
    .bar-fill.purple { background: var(--purple); }

    .daily-chart {
      display: flex; align-items: flex-end; gap: 6px; height: 130px;
      padding: 12px 4px 4px; overflow-x: auto;
    }
    .day-col {
      flex: 1; min-width: 22px; display: flex; flex-direction: column; align-items: center; gap: 4px; height: 100%; justify-content: flex-end;
    }
    .day-bar-wrap { width: 100%; max-width: 28px; flex: 1; display: flex; align-items: flex-end; background: var(--surface-2); border-radius: 6px; overflow: hidden; }
    .day-bar { width: 100%; background: var(--green); border-radius: 6px 6px 0 0; min-height: 2px; }
    .day-lbl { font-size: 10px; color: var(--muted); white-space: nowrap; }

    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
    th { color: var(--muted); font-weight: 600; font-size: 11.5px; }
    .tag {
      display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700;
    }
    .tag-ok { background: var(--green-soft); color: var(--green); }
    .tag-fail { background: rgba(220,38,38,0.12); color: var(--red); }

    .dl-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
    @media (max-width: 820px) { .dl-grid { grid-template-columns: repeat(2, 1fr); } }
    .dl-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 16px; display: flex; flex-direction: column; gap: 6px;
    }
    .dl-card strong { font-size: 14px; }
    .dl-card span { font-size: 12px; color: var(--muted); }

    .privacy-box {
      margin-top: 24px; padding: 14px 18px; border-radius: var(--radius);
      background: var(--surface-2); border: 1px solid var(--border);
      font-size: 12.5px; color: var(--muted);
    }
    .empty { color: var(--muted); font-size: 13px; padding: 14px 0; text-align: center; }
  </style>
</head>
<body>
  <div class="container">
    <nav class="nav">
      <div class="brand">
        <span>⚡ nat4punch</span>
        <span class="brand-badge">28 维 NAT4 穿透 · E2EE</span>
      </div>
      <div class="nav-links">
        <a class="btn" href="#stats">实时成功率</a>
        <a class="btn" href="#downloads">全平台下载</a>
        <a class="btn" href="/api/stats" target="_blank">JSON API</a>
        <a class="btn btn-primary" href="https://github.com/QwQPoP1234567/nat4punch/releases" target="_blank">GitHub Releases</a>
      </div>
    </nav>

    <section class="hero">
      <div>
        <h1>专治对称型 NAT4 的<br/>全链路加密多人虚拟局域网</h1>
        <p>零公网服务器 · ChaCha20-Poly1305 端到端加密 · 28 种穿透技术（含 N4X 变形伪装、ICE-TCP 8 端口矩阵、多跳 PCP 与 5 跳 P2P 成员接力），支持 Windows / Linux / 群晖 DSM 7 / Android。</p>
        <div class="pills">
          <span class="pill">🔒 ChaCha20-Poly1305 E2EE</span>
          <span class="pill">🚀 4.5s 全协议并发竞速</span>
          <span class="pill">🧩 信令自动能力协商</span>
          <span class="pill">🕸️ 最多 5 跳 P2P 接力</span>
        </div>
        <div class="nav-links">
          <a class="btn btn-primary" href="https://github.com/QwQPoP1234567/nat4punch/releases/latest" target="_blank">下载最新版本</a>
          <a class="btn" href="https://github.com/QwQPoP1234567/nat4punch" target="_blank">查看开源仓库</a>
        </div>
      </div>

      <div class="hero-rate-card" id="stats">
        <div class="sub-label">全网历史打洞直连成功率（实时持久化存储）</div>
        <div class="big-rate" id="kpi-rate">--%</div>
        <div class="sub-label" id="kpi-updated">正在加载 Cloudflare Durable Object 实时统计...</div>
        <div class="mini-grid">
          <div>
            <div class="mini-val" id="kpi-total">0</div>
            <div class="mini-lbl">累计打洞次数</div>
          </div>
          <div>
            <div class="mini-val" id="kpi-success" style="color:var(--green)">0</div>
            <div class="mini-lbl">直连成功次数</div>
          </div>
          <div>
            <div class="mini-val" id="kpi-ms">-</div>
            <div class="mini-lbl">平均成功耗时</div>
          </div>
        </div>
      </div>
    </section>

    <div class="section-title">
      <span>📊 NAT 组合成功率 &amp; 穿透策略命中榜</span>
      <span class="section-sub">每 15 秒自动刷新 · 助你定位最难穿透的网络组合与最高效策略</span>
    </div>
    <div class="grid-2">
      <div class="card">
        <div style="font-weight:700;margin-bottom:12px;">按 NAT 类型组合成功率</div>
        <div class="bar-list" id="nat-pair-list"><div class="empty">暂无数据</div></div>
      </div>
      <div class="card">
        <div style="font-weight:700;margin-bottom:12px;">穿透策略命中排行（成功次数）</div>
        <div class="bar-list" id="strategy-list"><div class="empty">暂无数据</div></div>
      </div>
    </div>

    <div class="section-title">
      <span>📈 各版本成功率对比 &amp; 平台分布</span>
      <span class="section-sub">每次算法升级后直观对比各版本穿透成功率变化</span>
    </div>
    <div class="grid-2">
      <div class="card">
        <div style="font-weight:700;margin-bottom:12px;">按客户端版本成功率（升级效果对比）</div>
        <div class="bar-list" id="version-list"><div class="empty">暂无数据</div></div>
      </div>
      <div class="card">
        <div style="font-weight:700;margin-bottom:12px;">按运行平台统计</div>
        <div class="bar-list" id="platform-list"><div class="empty">暂无数据</div></div>
      </div>
    </div>

    <div class="section-title">
      <span>📅 最近 30 天每日打洞成功率趋势</span>
      <span class="section-sub">柱高代表当日直连成功率</span>
    </div>
    <div class="card">
      <div class="daily-chart" id="daily-chart"><div class="empty" style="width:100%">暂无每日统计数据</div></div>
    </div>

    <div class="section-title">
      <span>🛰️ 最近匿名打洞流水（脱敏）</span>
      <span class="section-sub">仅展示 NAT 类型、平台、策略、版本与耗时，不含任何 IP 或房间信息</span>
    </div>
    <div class="card table-wrap">
      <table>
        <thead>
          <tr>
            <th>时间</th>
            <th>结果</th>
            <th>NAT 组合</th>
            <th>平台组合</th>
            <th>命中策略 / 原因</th>
            <th>耗时</th>
            <th>版本</th>
          </tr>
        </thead>
        <tbody id="recent-tbody">
          <tr><td colspan="7" class="empty">等待客户端上报数据...</td></tr>
        </tbody>
      </table>
    </div>

    <div class="section-title" id="downloads">
      <span>📦 全平台下载（参考 Tailscale 一体化体验）</span>
      <span class="section-sub">GitHub Actions 自动构建四端安装包</span>
    </div>
    <div class="dl-grid">
      <a class="dl-card" href="https://github.com/QwQPoP1234567/nat4punch/releases/latest" target="_blank">
        <strong>🪟 Windows x64</strong>
        <span>单文件内嵌 Wintun，双击直达 Web 控制台</span>
      </a>
      <a class="dl-card" href="https://github.com/QwQPoP1234567/nat4punch/releases/latest" target="_blank">
        <strong>🐧 Linux x64 / ARM64</strong>
        <span>支持 CLI 一键 up 与 systemd 守护 + Raw 绕道</span>
      </a>
      <a class="dl-card" href="https://github.com/QwQPoP1234567/nat4punch/releases/latest" target="_blank">
        <strong>🗄️ 群晖 DSM 7 SPK</strong>
        <span>x86_64 / ARMv8 原生套件，支持 Fake-TCP / ESP / GRE</span>
      </a>
      <a class="dl-card" href="https://github.com/QwQPoP1234567/nat4punch/releases/latest" target="_blank">
        <strong>📱 Android APK</strong>
        <span>免 Root VpnService，底部 4 分区移动端专属 UI</span>
      </a>
    </div>

    <div class="privacy-box">
      <strong>🔒 透明隐私说明：</strong>本页面展示的所有数据均来自客户端匿名遥测，<strong>仅收集</strong>：本端/对端 NAT 类型分类、平台名称、客户端版本号、打洞成功/失败状态、命中策略名与耗时（毫秒）。<strong>绝不收集</strong>任何公网/内网 IP 地址、房间号、房间密码、设备名或通信内容。用户可在任意客户端（Windows / Linux / 群晖 / Android）的设置中随时一键关闭匿名上报。
    </div>
  </div>

  <script>
    const STRATEGY_CN = {
      'LAN-Direct': '同局域网直连',
      'LAN/Hairpin-Gentle-Direct': '同局域网/温和回环直连',
      'LAN/UPnP-Direct': '同局域网/UPnP/PCP 直连',
      'UPnP/PCP-Direct': 'UPnP/多跳PCP(RFC6887)直连',
      'IPv6-Direct': '多 IPv6 并发直连',
      'PortPreservation-Strike': '源端口保持突袭直连',
      'Cone/Predict-Direct': '锥形/端口速度预测直连',
      'Dual-NAT4-PortPrediction-Matrix': '双 NAT4 端口预测矩阵',
      'Cone-vs-NAT4-PBA-ExpandingSweep': '锥形对 PBA 三环扩扫',
      'NAT4-PBA-BlockStrike': 'PBA 端口块定向扫射',
      'NAT4-PBA-vs-Cone-Punch': 'PBA 对锥形稳态打洞',
      'NAT4-SuperBirthday-MultiSocket': 'NAT4 超级生日多套接字',
      'NAT4-SuperBirthday-PortSpray': 'NAT4 全端口超级扫射',
      'Dual-Random-NAT4-AggressiveMatrix': '双随机 NAT4 多波矩阵',
      'QUIC-PathChallenge-Direct': 'QUIC 路径验证直连',
      'N4X-QUIC-Mimic-Direct': 'N4X 自创 QUIC 伪装直连',
      'N4X-DNS-Mimic-Direct': 'N4X 自创 DNS 伪装直连',
      'TCP-P2P-Direct': 'ICE-TCP 8端口矩阵直连',
      'Fake-TCP-Raw': 'Fake-TCP 伪状态机直连',
      'ESP-Proto50-Direct': 'IPsec ESP(50) 绕道直连',
      'GRE-Proto47-Direct': 'GRE(47) 绕道直连',
      'ICMP-Echo-Tunnel': 'ICMP(1) Echo 隧道直连',
      'UDPLite-Proto136-Direct': 'UDP-Lite(136) 绕道直连',
    };
    const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const cnStrat = (s) => STRATEGY_CN[s] ? STRATEGY_CN[s] + ' (' + s + ')' : (s || '-');

    function renderRateBars(elId, entries, colorClass) {
      const el = document.getElementById(elId);
      if (!entries.length) { el.innerHTML = '<div class="empty">暂无上报数据</div>'; return; }
      el.innerHTML = entries.map(([name, st]) => {
        const pct = st.attempts > 0 ? ((st.success / st.attempts) * 100) : 0;
        const avg = st.success > 0 ? Math.round(st.total_ms / st.success) + 'ms' : '-';
        return '<div class="bar-row">'
          + '<div class="bar-head"><span class="bar-name">' + esc(name) + '</span>'
          + '<span class="bar-meta">' + pct.toFixed(1) + '% (' + st.success + '/' + st.attempts + ' · 均' + avg + ')</span></div>'
          + '<div class="bar-track"><div class="bar-fill ' + colorClass + '" style="width:' + pct.toFixed(1) + '%"></div></div>'
          + '</div>';
      }).join('');
    }

    function renderStrategyBars(elId, entries) {
      const el = document.getElementById(elId);
      if (!entries.length) { el.innerHTML = '<div class="empty">暂无成功策略记录</div>'; return; }
      const maxHit = Math.max(...entries.map(e => e[1].success), 1);
      el.innerHTML = entries.map(([name, st]) => {
        const w = (st.success / maxHit) * 100;
        const avg = st.success > 0 ? Math.round(st.total_ms / st.success) + 'ms' : '-';
        return '<div class="bar-row">'
          + '<div class="bar-head"><span class="bar-name">' + esc(cnStrat(name)) + '</span>'
          + '<span class="bar-meta">' + st.success + ' 次 · 均 ' + avg + '</span></div>'
          + '<div class="bar-track"><div class="bar-fill purple" style="width:' + w.toFixed(1) + '%"></div></div>'
          + '</div>';
      }).join('');
    }

    async function loadStats() {
      try {
        const res = await fetch('/api/stats');
        const d = await res.json();
        const total = d.total_attempts || 0;
        const ok = d.total_success || 0;
        const rate = total > 0 ? ((ok / total) * 100).toFixed(1) + '%' : '暂无数据';
        document.getElementById('kpi-rate').textContent = rate;
        document.getElementById('kpi-total').textContent = total.toLocaleString();
        document.getElementById('kpi-success').textContent = ok.toLocaleString();
        document.getElementById('kpi-ms').textContent = ok > 0 ? Math.round((d.total_success_ms || 0) / ok) + ' ms' : '-';
        document.getElementById('kpi-updated').textContent = '数据存储于 Cloudflare Durable Object · 更新于 ' + new Date().toLocaleTimeString();

        const natPairs = Object.entries(d.by_nat_pair || {}).sort((a,b) => b[1].attempts - a[1].attempts).slice(0, 10);
        renderRateBars('nat-pair-list', natPairs, 'green');

        const strategies = Object.entries(d.by_strategy || {}).sort((a,b) => b[1].success - a[1].success).slice(0, 10);
        renderStrategyBars('strategy-list', strategies);

        const versions = Object.entries(d.by_version || {}).sort((a,b) => b[0].localeCompare(a[0])).slice(0, 8);
        renderRateBars('version-list', versions, '');

        const platforms = Object.entries(d.by_platform || {}).sort((a,b) => b[1].attempts - a[1].attempts).slice(0, 8);
        renderRateBars('platform-list', platforms, 'green');

        const daily = Object.entries(d.daily || {}).sort((a,b) => a[0].localeCompare(b[0])).slice(-30);
        const dailyEl = document.getElementById('daily-chart');
        if (!daily.length) {
          dailyEl.innerHTML = '<div class="empty" style="width:100%">暂无每日统计数据</div>';
        } else {
          dailyEl.innerHTML = daily.map(([day, st]) => {
            const pct = st.attempts > 0 ? Math.round((st.success / st.attempts) * 100) : 0;
            return '<div class="day-col" title="' + esc(day) + ': ' + pct + '% (' + st.success + '/' + st.attempts + ')">'
              + '<div class="day-bar-wrap"><div class="day-bar" style="height:' + Math.max(pct, 3) + '%"></div></div>'
              + '<div class="day-lbl">' + esc(day.slice(5)) + '</div>'
              + '</div>';
          }).join('');
        }

        const recent = d.recent || [];
        const tbody = document.getElementById('recent-tbody');
        if (!recent.length) {
          tbody.innerHTML = '<tr><td colspan="7" class="empty">暂无打洞流水记录</td></tr>';
        } else {
          tbody.innerHTML = recent.map(r => {
            const t = new Date(r.ts).toLocaleString();
            const badge = r.success
              ? '<span class="tag tag-ok">成功</span>'
              : '<span class="tag tag-fail">失败</span>';
            return '<tr>'
              + '<td>' + esc(t) + '</td>'
              + '<td>' + badge + '</td>'
              + '<td>' + esc(r.nat_pair) + '</td>'
              + '<td>' + esc(r.platform_pair) + '</td>'
              + '<td>' + esc(r.success ? cnStrat(r.strategy) : (r.strategy || '未命中')) + '</td>'
              + '<td>' + esc(r.duration_ms) + ' ms</td>'
              + '<td>' + esc(r.version) + '</td>'
              + '</tr>';
          }).join('');
        }
      } catch (e) {
        document.getElementById('kpi-updated').textContent = '统计加载失败: ' + e;
      }
    }
    loadStats();
    setInterval(loadStats, 15000);
  </script>
</body>
</html>`;
