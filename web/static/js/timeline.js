// Draw from the saved summary. No polling or external chart dependencies.
(() => {
  const host = document.getElementById("timeline");
  if (!host) return;
  const series = JSON.parse(host.dataset.points);
  const info = document.getElementById("point-info");
  const peak = Math.max(...series.map(p => p.count), 1);
  const top = Math.ceil(peak / 4) * 4;
  const ns = "http://www.w3.org/2000/svg";
  let selected = Math.max(0, series.findIndex(p => p.count === peak));
  function draw() {
    const width = host.clientWidth;
    if (!width) return;
    const height = 174, left = 47, right = width - 9;
    const x = i => left + (right - left) * (series.length === 1 ? 0.5 : i / (series.length - 1));
    const y = n => height - 6 - n / top * (height - 20);
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", width);
    svg.setAttribute("height", height + 27);
    svg.setAttribute("aria-hidden", "true");
    const add = (type, attributes, parent = svg) => {
      const el = document.createElementNS(ns, type);
      Object.entries(attributes).forEach(([key, value]) => el.setAttribute(key, value));
      parent.append(el);
      return el;
    };
    const gradient = add("linearGradient", {id:"wash", x1:0, x2:0, y1:0, y2:1}, add("defs", {}));
    add("stop", {offset:0, "stop-color":"currentColor", "stop-opacity":0.33}, gradient);
    add("stop", {offset:1, "stop-color":"currentColor", "stop-opacity":0.01}, gradient);
    const format = new Intl.NumberFormat("en", {notation:"compact", maximumFractionDigits:1});
    for (let i = 0; i <= 4; i++) {
      const value = i * top / 4;
      add("line", {x1:left, x2:right, y1:y(value), y2:y(value), class:"gridline"});
      add("text", {x:left - 10, y:y(value) + 4, "text-anchor":"end"}).textContent = format.format(value);
    }
    const ticks = Math.min(series.length, Math.max(2, Math.floor((right-left) / 74)));
    for (let i = 0; i < ticks; i++) {
      const j = Math.round(i * (series.length - 1) / Math.max(1, ticks - 1));
      const align = ticks === 1 ? "middle" : i === 0 ? "start" : i === ticks-1 ? "end" : "middle";
      add("text", {x:x(j), y:height+17, "text-anchor":align}).textContent = series[j].start.slice(11);
    }
    const path = series.map((p,i) => (i ? "L" : "M") + x(i) + " " + y(p.count)).join(" ");
    add("path", {d:path+" V"+y(0)+" H"+left+" Z", fill:"url(#wash)"});
    add("path", {d:path, fill:"none", stroke:"currentColor", "stroke-width":2.4, "stroke-linejoin":"round"});
    const mark = add("line", {y1:5, y2:y(0), stroke:"currentColor", "stroke-dasharray":"3 4"});
    const point = add("circle", {r:5, stroke:"var(--surface)", "stroke-width":2, fill:"currentColor"});
    const scrub = document.createElement("input");
    scrub.type = "range";
    scrub.min = 0;
    scrub.max = series.length - 1;
    scrub.value = selected;
    scrub.setAttribute("aria-label", "Inspect packet activity by time");
    function show(i) {
      selected = i;
      const item = series[i];
      mark.setAttribute("x1", x(i));
      mark.setAttribute("x2", x(i));
      point.setAttribute("cx", x(i));
      point.setAttribute("cy", y(item.count));
      info.textContent = item.start + " UTC · " + item.count.toLocaleString() + " packets";
      scrub.setAttribute("aria-valuetext", info.textContent);
    }
    scrub.oninput = () => show(Number(scrub.value));
    scrub.onpointermove = e => {
      if (e.pointerType !== "mouse" || e.buttons) return;
      const offset = e.clientX - host.getBoundingClientRect().left;
      scrub.value = Math.round((offset - left) / (right-left) * (series.length - 1));
      show(Number(scrub.value));
    };
    host.replaceChildren(svg, scrub);
    show(selected);
  }
  new ResizeObserver(draw).observe(host);
})();
