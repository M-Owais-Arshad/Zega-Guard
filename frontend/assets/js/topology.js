const CARD_WIDTH = 192;
const CARD_HEIGHT = 68;
const palette = { line: "#6f7785", selected: "#34c47c", blocked: "#dba03a", dim: "#4e5460" };
const roleGlyphs = [
  [/gateway|router|proxy|firewall/i, "↔"],
  [/database|storage|backup|vault/i, "▤"],
  [/management|admin/i, "◆"],
  [/application|web|server/i, "▧"]
];

function node(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (className) item.className = className;
  return item;
}

function exitPoint(start, end) {
  const dx = end.x - start.x;
  const dy = end.y - start.y;
  const denom = Math.max(Math.abs(dx) / (CARD_WIDTH / 2 + 5), Math.abs(dy) / (CARD_HEIGHT / 2 + 5));
  if (!denom) return { x: start.x, y: start.y };
  const ratio = 1 / denom;
  return { x: start.x + dx * ratio, y: start.y + dy * ratio };
}

export class TopologyMap {
  constructor({ viewport, canvas, layer, picker, zoom, empty, inspect }) {
    Object.assign(this, { viewport, canvas, layer, picker, zoom, empty, inspect });
    this.context = canvas.getContext("2d");
    this.points = new Map();
    this.links = [];
    this.view = { x: 0, y: 0, scale: 1 };
    this.width = 0;
    this.height = 0;
    this.drawFrame = null;
    this.activePointers = new Map();
    this.pinchStart = null;
    this.monoFont = getComputedStyle(document.documentElement).getPropertyValue("--mono").trim() || "Consolas, monospace";
    picker.addEventListener("change", () => {
      if (picker.value) this.select(picker.value, true);
    });
    this.resizeObserver = new ResizeObserver(() => this.resize());
    this.resizeObserver.observe(viewport);
    viewport.addEventListener("wheel", event => {
      event.preventDefault();
      const rect = viewport.getBoundingClientRect();
      const mx = event.clientX - rect.left;
      const my = event.clientY - rect.top;
      const factor = event.deltaY < 0 ? 1.12 : 1 / 1.12;
      const next = Math.min(2, Math.max(0.12, this.view.scale * factor));
      const worldX = (mx - this.view.x) / this.view.scale;
      const worldY = (my - this.view.y) / this.view.scale;
      this.view.scale = next;
      this.view.x = mx - worldX * next;
      this.view.y = my - worldY * next;
      this.queueDraw();
    }, { passive: false });
    viewport.addEventListener("pointerdown", event => {
      if (event.button !== 0 || event.target.closest("button")) return;
      this.activePointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
      viewport.setPointerCapture(event.pointerId);
      if (this.activePointers.size === 1) {
        this.panStart = { id: event.pointerId, x: event.clientX, y: event.clientY,
          viewX: this.view.x, viewY: this.view.y };
        viewport.classList.add("is-panning");
      } else if (this.activePointers.size === 2) {
        const [a, b] = [...this.activePointers.values()];
        const rect = viewport.getBoundingClientRect();
        this.pinchStart = {
          dist: Math.hypot(b.x - a.x, b.y - a.y) || 1,
          scale: this.view.scale,
          mx: (a.x + b.x) / 2 - rect.left,
          my: (a.y + b.y) / 2 - rect.top,
          worldX: ((a.x + b.x) / 2 - rect.left - this.view.x) / this.view.scale,
          worldY: ((a.y + b.y) / 2 - rect.top - this.view.y) / this.view.scale
        };
      }
    });
    viewport.addEventListener("pointermove", event => {
      if (!this.activePointers.has(event.pointerId)) return;
      this.activePointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
      if (this.activePointers.size === 2 && this.pinchStart) {
        const [a, b] = [...this.activePointers.values()];
        const dist = Math.hypot(b.x - a.x, b.y - a.y) || 1;
        const next = Math.min(2, Math.max(0.12, this.pinchStart.scale * (dist / this.pinchStart.dist)));
        this.view.scale = next;
        this.view.x = this.pinchStart.mx - this.pinchStart.worldX * next;
        this.view.y = this.pinchStart.my - this.pinchStart.worldY * next;
        this.queueDraw();
      } else if (this.panStart && this.panStart.id === event.pointerId && this.activePointers.size === 1) {
        this.view.x = this.panStart.viewX + event.clientX - this.panStart.x;
        this.view.y = this.panStart.viewY + event.clientY - this.panStart.y;
        this.queueDraw();
      }
    });
    const endPointer = event => {
      this.activePointers.delete(event.pointerId);
      if (this.activePointers.size < 2) this.pinchStart = null;
      if (this.panStart?.id === event.pointerId) this.panStart = null;
      if (!this.activePointers.size) viewport.classList.remove("is-panning");
    };
    viewport.addEventListener("pointerup", endPointer);
    viewport.addEventListener("pointercancel", endPointer);
    viewport.addEventListener("lostpointercapture", endPointer);
  }

  destroy() {
    this.resizeObserver?.disconnect();
    if (this.drawFrame !== null) cancelAnimationFrame(this.drawFrame);
  }

  load(hosts, links) {
    this.links = links;
    this.points.clear();
    const cards = [];
    const options = [new Option("Select asset", "")];
    const placed = [];
    for (const host of hosts) {
      const point = { x: host.x, y: host.y, host };
      let step = 0;
      while (placed.some(other =>
        Math.abs(point.x - other.x) < CARD_WIDTH + 12 && Math.abs(point.y - other.y) < CARD_HEIGHT + 12)) {
        step++;
        if (step % 2 === 0) point.x = host.x + Math.floor(step / 2) * (CARD_WIDTH + 16);
        else point.y = host.y + Math.ceil(step / 2) * (CARD_HEIGHT + 12);
        if (step > 48) {
          point.y += CARD_HEIGHT + 12;
          break;
        }
      }
      placed.push(point);
      const card = node("button", undefined, "asset-card");
      card.type = "button";
      card.dataset.asset = String(host.id);
      card.classList.toggle("is-isolated", Boolean(host.is_isolated));
      card.title = `${host.name} · ${host.ip} · ${host.role}${host.is_isolated ? " · Isolated" : ""}`;
      card.setAttribute("aria-label", `${host.name}, ${host.role}, ${host.ip}${host.is_isolated ? ", isolated" : ""}`);
      const icon = node("span", roleGlyphs.find(([pattern]) => pattern.test(host.role))?.[1] || "◇", "asset-glyph");
      icon.setAttribute("aria-hidden", "true");
      const label = node("span", undefined, "asset-card-text");
      label.append(node("strong", host.name), node("small", host.ip));
      card.append(icon, label);
      card.style.left = `${point.x}px`;
      card.style.top = `${point.y}px`;
      card.addEventListener("click", () => this.select(host.name));
      card.addEventListener("focus", () => this.keepInView(point));
      point.card = card;
      this.points.set(host.name, point);
      cards.push(card);
      options.push(new Option(`${host.name} · ${host.ip}`, host.name));
    }
    this.layer.replaceChildren(...cards);
    this.picker.replaceChildren(...options);
    this.picker.disabled = !hosts.length;
    this.empty.hidden = Boolean(hosts.length);
    this.select(this.points.has(this.selected) ? this.selected : hosts[0]?.name);
    this.fit();
  }

  select(name, center = false) {
    this.selected = name;
    this.picker.value = name || "";
    for (const [key, point] of this.points) {
      point.card.setAttribute("aria-pressed", String(key === name));
    }
    const point = this.points.get(name);
    if (center && point) {
      if (this.viewport.clientWidth < 560) this.view.scale = Math.max(.85, this.view.scale);
      this.center(point);
    }
    this.inspect(point?.host, this.links.filter(link => link.source_host === name || link.target_host === name));
    this.queueDraw();
  }

  resize() {
    const { clientWidth, clientHeight } = this.viewport;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (!clientWidth || !clientHeight || (clientWidth === this.width && clientHeight === this.height && dpr === this.dpr)) return;
    this.width = clientWidth;
    this.height = clientHeight;
    this.dpr = dpr;
    this.canvas.width = Math.round(clientWidth * this.dpr);
    this.canvas.height = Math.round(clientHeight * this.dpr);
    this.fit();
  }

  fit() {
    if (!this.points.size || !this.viewport.clientWidth) return;
    const coords = [...this.points.values()];
    const xs = coords.map(point => point.x);
    const ys = coords.map(point => point.y);
    const bounds = { left: Math.min(...xs), right: Math.max(...xs), top: Math.min(...ys), bottom: Math.max(...ys) };
    const width = this.viewport.clientWidth;
    const height = this.viewport.clientHeight;
    const inset = 2 * parseFloat(getComputedStyle(this.viewport).paddingLeft);
    this.view.scale = Math.max(0.12, Math.min(1.25, (width - inset) / (bounds.right - bounds.left + CARD_WIDTH),
      (height - inset) / (bounds.bottom - bounds.top + CARD_HEIGHT)));
    this.center({ x: (bounds.left + bounds.right) / 2, y: (bounds.top + bounds.bottom) / 2 });
  }

  center(point) {
    this.view.x = this.viewport.clientWidth / 2 - point.x * this.view.scale;
    this.view.y = this.viewport.clientHeight / 2 - point.y * this.view.scale;
    this.queueDraw();
  }

  keepInView(point) {
    const { x, y, scale } = this.view;
    const px = x + point.x * scale;
    const py = y + point.y * scale;
    const marginX = CARD_WIDTH * scale / 2;
    const marginY = CARD_HEIGHT * scale / 2;
    if (px < marginX || px > this.width - marginX || py < marginY || py > this.height - marginY) {
      this.center(point);
    }
  }

  magnify(factor) {
    const { x, y, scale } = this.view;
    const next = Math.min(2, Math.max(0.12, scale * factor));
    const around = this.points.get(this.selected) || {
      x: (this.width / 2 - x) / scale, y: (this.height / 2 - y) / scale
    };
    this.view.scale = next;
    this.center(around);
  }

  queueDraw() {
    if (this.drawFrame !== null) return;
    this.drawFrame = requestAnimationFrame(() => {
      this.drawFrame = null;
      this.draw();
    });
  }

  draw() {
    const ctx = this.context;
    const { x, y, scale } = this.view;
    if (!ctx || !this.width) return;
    this.layer.style.transform = `translate(${x}px, ${y}px) scale(${scale})`;
    this.zoom.value = `${Math.round(scale * 100)}%`;
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, this.width, this.height);
    ctx.translate(x, y);
    ctx.scale(scale, scale);
    const pairSet = new Set(this.links.map(link => `${link.source_host}->${link.target_host}`));
    for (const link of this.links) {
      const source = this.points.get(link.source_host);
      const target = this.points.get(link.target_host);
      if (!source || !target || source === target) continue;
      const related = this.selected === source.host.name || this.selected === target.host.name;
      const blocked = link.is_blocked || source.host.is_isolated || target.host.is_isolated;
      const color = blocked ? palette.blocked : related ? palette.selected : this.selected ? palette.dim : palette.line;
      const start = exitPoint(source, target);
      const end = exitPoint(target, source);
      const dx = end.x - start.x;
      const dy = end.y - start.y;
      if (dx * (target.x - source.x) + dy * (target.y - source.y) <= 0) continue;
      const bidi = pairSet.has(`${link.target_host}->${link.source_host}`);
      const dist = Math.hypot(dx, dy) || 1;
      const nx = -dy / dist;
      const ny = dx / dist;
      const curveOffset = bidi ? 22 : 0;
      const ctrlX = (start.x + end.x) / 2 + nx * curveOffset;
      const ctrlY = (start.y + end.y) / 2 + ny * curveOffset;
      const endTangentX = bidi ? end.x - ctrlX : dx;
      const endTangentY = bidi ? end.y - ctrlY : dy;
      const angle = Math.atan2(endTangentY, endTangentX);
      ctx.strokeStyle = color;
      ctx.fillStyle = color;
      ctx.lineWidth = related ? 2 : 1.4;
      ctx.setLineDash(blocked ? [6, 5] : []);
      ctx.beginPath();
      ctx.moveTo(start.x, start.y);
      if (bidi) ctx.quadraticCurveTo(ctrlX, ctrlY, end.x, end.y);
      else ctx.lineTo(end.x, end.y);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(end.x, end.y);
      ctx.lineTo(end.x - 8 * Math.cos(angle - .48), end.y - 8 * Math.sin(angle - .48));
      ctx.lineTo(end.x - 8 * Math.cos(angle + .48), end.y - 8 * Math.sin(angle + .48));
      ctx.fill();
      if (related && scale >= .58 && dist > 40) {
        const label = `${link.protocol}/${link.port}`;
        const centerX = bidi ? 0.25 * start.x + 0.5 * ctrlX + 0.25 * end.x : (start.x + end.x) / 2;
        const centerY = bidi ? 0.25 * start.y + 0.5 * ctrlY + 0.25 * end.y : (start.y + end.y) / 2;
        ctx.font = `11px ${this.monoFont}`;
        const badgeWidth = ctx.measureText(label).width + 12;
        ctx.fillStyle = "#191a1c";
        ctx.fillRect(centerX - badgeWidth / 2, centerY - 10, badgeWidth, 20);
        ctx.fillStyle = blocked ? palette.blocked : "#d1e8dc";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(label, centerX, centerY);
      }
    }
  }
}
