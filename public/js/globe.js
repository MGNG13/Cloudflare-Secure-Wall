// 3D point-cloud globe. Every drawn element is backed by data:
//  · land dots        -> Natural Earth 1:110m land polygons (sampled server-side)
//  · red/amber nodes  -> client IPs from Cloudflare Security Events (geolocated via IP intelligence,
//                        or the Natural Earth label point of the country Cloudflare reported)
//  · squares          -> Cloudflare data centers (edgeColoName) that handled those requests,
//                        positioned with OurAirports IATA coordinates, coloured by cloudflarestatus.com
//  · arcs             -> request path: client IP -> Cloudflare edge colo
(function () {
  const ACTION_COLORS = {
    block: [220, 38, 38], managed_challenge: [217, 119, 6], challenge: [217, 119, 6], js_challenge: [217, 119, 6],
    jschallenge: [217, 119, 6], log: [124, 58, 237], skip: [5, 150, 105], allow: [5, 150, 105],
  };
  const colorOf = (action, a = 1) => `rgba(${(ACTION_COLORS[action] || [29, 78, 216]).join(',')},${a})`;

  function createGlobe({ canvas, panel, tooltip, stateLabel, onOpenIp, describe }) {
    const ctx = canvas.getContext('2d');
    let width = 0; let height = 0; let dpr = 1;
    let rotation = -0.45; let tilt = -0.2; let zoom = 1;
    let active = false; let rafId = 0; let lastFrameAt = 0;
    let dragging = false; let suppressClick = false; let pointerLast = null; let manualDrag = false;
    let dragVelocity = 0; let lastPointerAt = 0; let inertiaVelocity = 0;
    let hoveredKey = null; let lastPointer = { x: 0, y: 0 };
    let land = []; let countries = {}; let colos = {}; let coloStatus = {};
    let markers = []; let arcs = []; let usedColos = [];
    const geoByIp = new Map();
    const projected = [];
    const grid = [];
    for (let lon = -180; lon < 180; lon += 20) grid.push(Array.from({ length: 57 }, (_, i) => ({ lat: -84 + i * 3, lon })));
    for (let lat = -60; lat <= 60; lat += 20) grid.push(Array.from({ length: 121 }, (_, i) => ({ lat, lon: -180 + i * 3 })));

    function resize() {
      const rect = panel.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return false;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = rect.width; height = rect.height;
      canvas.width = Math.floor(width * dpr); canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`; canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      return true;
    }
    function vec(lat, lon) {
      const la = (lat * Math.PI) / 180; const lo = (lon * Math.PI) / 180;
      return [Math.cos(la) * Math.sin(lo), Math.sin(la), Math.cos(la) * Math.cos(lo)];
    }
    function projectVec([vx, vy, vz], radius, cx, cy) {
      const x = vx * Math.cos(rotation) + vz * Math.sin(rotation);
      const z0 = -vx * Math.sin(rotation) + vz * Math.cos(rotation);
      const y = vy * Math.cos(tilt) - z0 * Math.sin(tilt);
      const z = vy * Math.sin(tilt) + z0 * Math.cos(tilt);
      const p = 1 / (1.12 - z * 0.12);
      return { x: cx + x * radius * p, y: cy - y * radius * p, z };
    }
    const project = (lat, lon, r, cx, cy) => projectVec(vec(lat, lon), r, cx, cy);

    function positionFor(ip, country) {
      const g = geoByIp.get(ip);
      if (g && Number.isFinite(g.lat) && Number.isFinite(g.lon)) return { lat: g.lat, lon: g.lon, precise: true };
      const c = countries[String(country || '').toUpperCase()];
      return c ? { lat: c.lat, lon: c.lon, precise: false } : null;
    }
    function rebuild(events) {
      const byIp = new Map();
      for (const e of events) {
        if (!e.clientIP) continue;
        const m = byIp.get(e.clientIP) || { ip: e.clientIP, count: 0, actions: {}, colos: {}, event: e, country: e.clientCountryName };
        m.count++; m.actions[e.action] = (m.actions[e.action] || 0) + 1;
        if (e.edgeColoName) m.colos[e.edgeColoName] = (m.colos[e.edgeColoName] || 0) + 1;
        byIp.set(e.clientIP, m);
      }
      markers = [...byIp.values()].sort((a, b) => b.count - a.count).slice(0, 150).map((m) => ({
        ...m, action: Object.entries(m.actions).sort((a, b) => b[1] - a[1])[0][0], position: positionFor(m.ip, m.country),
      })).filter((m) => m.position);
      const coloCount = {};
      arcs = [];
      for (const m of markers) {
        for (const [code, n] of Object.entries(m.colos)) {
          const colo = colos[code];
          coloCount[code] = (coloCount[code] || 0) + n;
          if (colo?.lat != null) arcs.push({ from: m.position, to: { lat: colo.lat, lon: colo.lon }, action: m.action, ip: m.ip, seed: Math.random() });
        }
      }
      usedColos = Object.entries(coloCount).map(([code, count]) => ({ code, count, ...colos[code] })).filter((c) => c.lat != null);
    }

    function slerp(a, b, t) {
      const dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
      const omega = Math.acos(dot);
      if (omega < 1e-6) return a;
      const s = Math.sin(omega);
      const k1 = Math.sin((1 - t) * omega) / s; const k2 = Math.sin(t * omega) / s;
      return [a[0] * k1 + b[0] * k2, a[1] * k1 + b[1] * k2, a[2] * k1 + b[2] * k2];
    }

    function draw() {
      if (!active || width < 2) return;
      ctx.clearRect(0, 0, width, height);
      const radius = Math.min(width * 0.27, height * 0.42) * zoom;
      const cx = width / 2; const cy = height / 2 + 6;
      const now = performance.now();
      const halo = ctx.createRadialGradient(cx - radius * 0.25, cy - radius * 0.25, radius * 0.1, cx, cy, radius * 1.18);
      halo.addColorStop(0, 'rgba(255,255,255,0)'); halo.addColorStop(0.75, 'rgba(255,255,255,0)'); halo.addColorStop(1, 'rgba(0,0,0,0)');
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, radius * 1.18, 0, Math.PI * 2); ctx.fill();

      ctx.strokeStyle = 'rgba(24,87,176,.45)'; ctx.lineWidth = 0.9;
      for (const line of grid) {
        ctx.beginPath(); let started = false;
        for (const pt of line) {
          const p = project(pt.lat, pt.lon, radius, cx, cy);
          if (p.z > -0.05) { if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y); } else started = false;
        }
        ctx.stroke();
      }
      for (const [lat, lon] of land) {
        const p = project(lat, lon, radius, cx, cy);
        if (p.z < 0) continue;
        ctx.fillStyle = `rgba(29,78,216,${Math.min(1, 0.45 + p.z * 0.6)})`;
        ctx.fillRect(p.x - 0.8, p.y - 0.8, 1.2 + p.z * 0.6, 1.2 + p.z * 0.6);
      }
      // Arcs: client -> edge colo, lifted above the surface, with a travelling pulse.
      for (const arc of arcs) {
        const a = vec(arc.from.lat, arc.from.lon); const b = vec(arc.to.lat, arc.to.lon);
        const steps = 28; const pts = [];
        for (let i = 0; i <= steps; i++) {
          const t = i / steps; const v = slerp(a, b, t); const lift = 1 + Math.sin(Math.PI * t) * 0.18;
          pts.push(projectVec([v[0] * lift, v[1] * lift, v[2] * lift], radius, cx, cy));
        }
        if (pts.every((p) => p.z < -0.15)) continue;
        ctx.beginPath(); pts.forEach((p, i) => (i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)));
        ctx.strokeStyle = colorOf(arc.action, hoveredKey === arc.ip ? 1 : 0.6); ctx.lineWidth = hoveredKey === arc.ip ? 2 : 1.3; ctx.stroke();
        const head = pts[Math.floor(((now / 1600 + arc.seed) % 1) * steps)];
        if (head && head.z > -0.1) { ctx.fillStyle = colorOf(arc.action, 0.95); ctx.beginPath(); ctx.arc(head.x, head.y, 1.7, 0, Math.PI * 2); ctx.fill(); }
      }
      projected.length = 0;
      for (const colo of usedColos) {
        const p = project(colo.lat, colo.lon, radius, cx, cy);
        if (p.z < 0) continue;
        const status = coloStatus[colo.code] || colo.status;
        const ok = !status || status === 'operational';
        ctx.fillStyle = ok ? 'rgba(5,150,105,1)' : 'rgba(29,78,216,1)';
        ctx.strokeStyle = 'rgba(255,255,255,.95)'; ctx.lineWidth = 1;
        ctx.fillRect(p.x - 3.5, p.y - 3.5, 7, 7); ctx.strokeRect(p.x - 3.5, p.y - 3.5, 7, 7);
        projected.push({ ...p, type: 'colo', key: `colo:${colo.code}`, colo: { ...colo, status } });
      }
      const pulse = (now / 1200) % 1;
      for (const m of markers) {
        const p = project(m.position.lat, m.position.lon, radius, cx, cy);
        if (p.z < -0.02) continue;
        const selected = hoveredKey === m.ip;
        const size = 2.4 + Math.min(4, Math.log2(m.count + 1));
        ctx.save();
        ctx.strokeStyle = colorOf(m.action, selected ? 1 : 0.75 * (1 - pulse));
        ctx.beginPath(); ctx.arc(p.x, p.y, size + (selected ? 8 : pulse * 9), 0, Math.PI * 2); ctx.stroke();
        ctx.shadowColor = colorOf(m.action, 1); ctx.shadowBlur = selected ? 18 : 10;
        ctx.fillStyle = selected ? '#00337a' : colorOf(m.action, 1);
        ctx.beginPath(); ctx.arc(p.x, p.y, size, 0, Math.PI * 2); ctx.fill();
        if (!m.position.precise) { ctx.shadowBlur = 0; ctx.strokeStyle = 'rgba(30,42,60,.55)'; ctx.setLineDash([2, 2]); ctx.beginPath(); ctx.arc(p.x, p.y, size + 2.5, 0, Math.PI * 2); ctx.stroke(); ctx.setLineDash([]); }
        ctx.restore();
        projected.push({ ...p, type: 'ip', key: m.ip, marker: m });
      }
      ctx.strokeStyle = 'rgba(24,87,176,.6)'; ctx.lineWidth = 1.4;
      ctx.beginPath(); ctx.arc(cx, cy, radius, 0, Math.PI * 2); ctx.stroke();
    }

    const coasting = () => Math.abs(inertiaVelocity) > 0.000012;
    function updateControls() {
      if (stateLabel) stateLabel.textContent = dragging ? 'ROTACIÓN / MANUAL' : (coasting() ? 'ROTACIÓN / INERCIA' : 'ROTACIÓN / AUTOMÁTICA');
    }
    // Auto-rotation is always on: a drag takes over, the release coasts with friction,
    // and the slow automatic spin resumes as soon as the coast fades out.
    function tick(ts = performance.now()) {
      if (!active) { rafId = 0; return; }
      const dt = lastFrameAt ? Math.min(40, ts - lastFrameAt) : 16;
      lastFrameAt = ts;
      if (!dragging) {
        if (coasting()) {
          rotation += inertiaVelocity * dt; inertiaVelocity *= Math.exp(-dt / 720);
          if (!coasting()) { inertiaVelocity = 0; updateControls(); }
        }
        rotation += dt * 0.00009;
      }
      draw();
      rafId = requestAnimationFrame(tick);
    }
    function start() { if (active && !rafId) { lastFrameAt = 0; rafId = requestAnimationFrame(tick); } }
    function stop() { if (rafId) cancelAnimationFrame(rafId); rafId = 0; }

    function hit(x, y) {
      let best = null; let bestD = 16;
      for (const item of projected) { const d = Math.hypot(item.x - x, item.y - y); if (d < bestD) { best = item; bestD = d; } }
      return best;
    }
    function showTip(x, y, item) {
      tooltip.innerHTML = describe(item, geoByIp.get(item.key));
      tooltip.classList.add('visible');
      const tw = tooltip.offsetWidth || 260; const th = tooltip.offsetHeight || 150;
      tooltip.style.left = `${Math.max(8, Math.min(x + 16, width - tw - 8))}px`;
      tooltip.style.top = `${Math.max(8, Math.min(y + 16, height - th - 8))}px`;
    }
    function hideTip() { tooltip.classList.remove('visible'); hoveredKey = null; }

    canvas.addEventListener('pointerdown', (e) => {
      if (e.button !== undefined && e.button !== 0) return;
      dragging = true; pointerLast = { x: e.clientX, y: e.clientY }; lastPointerAt = performance.now();
      dragVelocity = 0; inertiaVelocity = 0; suppressClick = false; manualDrag = false;
      canvas.setPointerCapture?.(e.pointerId); hideTip(); canvas.style.cursor = 'grabbing';
    });
    canvas.addEventListener('pointermove', (e) => {
      const rect = canvas.getBoundingClientRect();
      if (dragging && pointerLast) {
        const dx = e.clientX - pointerLast.x; const dy = e.clientY - pointerLast.y;
        const now = performance.now(); const dtm = Math.max(8, now - lastPointerAt);
        dragVelocity = Math.max(-0.0015, Math.min(0.0015, dragVelocity * 0.62 + ((dx * 0.006) / dtm) * 0.38));
        lastPointerAt = now;
        if (Math.abs(dx) + Math.abs(dy) > 2) { suppressClick = true; if (!manualDrag) { manualDrag = true; updateControls(); } }
        rotation += dx * 0.006; tilt = Math.max(-1.1, Math.min(1.1, tilt + dy * 0.004));
        pointerLast = { x: e.clientX, y: e.clientY };
        return;
      }
      lastPointer = { x: e.clientX - rect.left, y: e.clientY - rect.top };
      const item = hit(lastPointer.x, lastPointer.y);
      if (!item) { hideTip(); canvas.style.cursor = 'grab'; return; }
      hoveredKey = item.key; canvas.style.cursor = 'pointer'; showTip(lastPointer.x, lastPointer.y, item);
    });
    const release = (e) => {
      if (!dragging) return;
      dragging = false; pointerLast = null;
      try { canvas.releasePointerCapture?.(e.pointerId); } catch { /* released */ }
      canvas.style.cursor = 'grab';
      if (manualDrag) inertiaVelocity = Math.max(-0.0012, Math.min(0.0012, dragVelocity * 1.15));
      updateControls();
    };
    canvas.addEventListener('pointerup', release);
    canvas.addEventListener('pointercancel', release);
    canvas.addEventListener('pointerleave', () => { if (!dragging) hideTip(); });
    canvas.addEventListener('wheel', (e) => { if (!e.ctrlKey && !e.metaKey) return; e.preventDefault(); zoom = Math.max(0.7, Math.min(2.4, zoom * (e.deltaY < 0 ? 1.08 : 0.93))); }, { passive: false });
    canvas.addEventListener('click', (e) => {
      if (suppressClick) { suppressClick = false; return; }
      const rect = canvas.getBoundingClientRect();
      const item = hit(e.clientX - rect.left, e.clientY - rect.top);
      if (item?.type === 'ip') onOpenIp(item.key, item.marker.event);
    });
    canvas.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') rotation -= 0.08; else if (e.key === 'ArrowRight') rotation += 0.08;
      else if (e.key === 'ArrowUp') tilt = Math.max(-1.1, tilt - 0.06); else if (e.key === 'ArrowDown') tilt = Math.min(1.1, tilt + 0.06);
      else if (e.key === '+' || e.key === '=') zoom = Math.min(2.4, zoom * 1.1); else if (e.key === '-') zoom = Math.max(0.7, zoom / 1.1);
      else return;
      e.preventDefault();
    });
    new ResizeObserver(() => { if (active) resize(); }).observe(panel);
    document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); else if (active) start(); });

    let lastEvents = [];
    updateControls();
    return {
      setReference(ref) {
        land = ref.land || []; countries = ref.countries || {}; colos = ref.colos || {}; coloStatus = ref.coloStatus || {};
        rebuild(lastEvents);
      },
      setEvents(events) { lastEvents = Array.isArray(events) ? events : []; rebuild(lastEvents); },
      setGeo(map) { for (const [ip, g] of Object.entries(map || {})) if (g) geoByIp.set(ip, g); rebuild(lastEvents); },
      missingGeoIps() { return [...new Set(lastEvents.map((e) => e.clientIP))].filter((ip) => ip && !geoByIp.has(ip)).slice(0, 80); },
      markGeoTried(ips) { for (const ip of ips) if (!geoByIp.has(ip)) geoByIp.set(ip, null); },
      stats() { return { markers: markers.length, precise: markers.filter((m) => m.position.precise).length, colos: usedColos.length, arcs: arcs.length }; },
      resetView() { rotation = -0.45; tilt = -0.2; zoom = 1; },
      resume() { active = true; resize(); updateControls(); start(); },
      suspend() { active = false; stop(); hideTip(); },
    };
  }
  window.createGlobe = createGlobe;
  window.GLOBE_ACTION_COLORS = ACTION_COLORS;
})();
