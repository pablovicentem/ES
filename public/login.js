(() => {
  const form = document.getElementById('login');
  const err = document.getElementById('err');
  const btn = document.getElementById('submit');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = '';
    btn.disabled = true;
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: form.username.value.trim(), password: form.password.value }),
        credentials: 'same-origin'
      });
      if (res.ok) { location.href = '/app/'; return; }
      const data = await res.json().catch(() => ({}));
      err.textContent = data.error || 'Error de autenticación';
      form.classList.remove('shake'); void form.offsetWidth; form.classList.add('shake');
      form.password.value = '';
      form.password.focus();
    } catch {
      err.textContent = 'No se pudo contactar con el servidor';
    } finally {
      btn.disabled = false;
    }
  });

  // Animated "network" background
  const c = document.getElementById('net');
  const ctx = c.getContext('2d');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let W, H, pts = [], DPR = Math.min(devicePixelRatio || 1, 2);
  function resize() {
    W = c.width = innerWidth * DPR; H = c.height = innerHeight * DPR;
    const n = Math.round((innerWidth * innerHeight) / 16000);
    pts = Array.from({ length: n }, () => ({
      x: Math.random() * W, y: Math.random() * H,
      vx: (Math.random() - .5) * .35 * DPR, vy: (Math.random() - .5) * .35 * DPR,
      r: (Math.random() * 1.6 + .6) * DPR, p: Math.random() * Math.PI * 2
    }));
  }
  function tick(t) {
    ctx.clearRect(0, 0, W, H);
    const max = 140 * DPR;
    for (let i = 0; i < pts.length; i++) {
      const a = pts[i];
      a.x += a.vx; a.y += a.vy;
      if (a.x < 0 || a.x > W) a.vx *= -1;
      if (a.y < 0 || a.y > H) a.vy *= -1;
      for (let j = i + 1; j < pts.length; j++) {
        const b = pts[j], dx = a.x - b.x, dy = a.y - b.y, d = Math.hypot(dx, dy);
        if (d < max) {
          ctx.strokeStyle = `rgba(${i % 2 ? '124,92,255' : '0,212,255'},${(1 - d / max) * .35})`;
          ctx.lineWidth = DPR * .8;
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        }
      }
      const glow = .6 + .4 * Math.sin(t / 700 + a.p);
      ctx.fillStyle = `rgba(180,200,255,${glow})`;
      ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2); ctx.fill();
    }
    if (!reduce) requestAnimationFrame(tick);
  }
  addEventListener('resize', resize);
  resize();
  requestAnimationFrame(tick);
})();
