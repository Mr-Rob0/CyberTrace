const $ = selector => document.querySelector(selector);
const statusBox = $("#status");
let submitting = false;

function feedback(text, error=false) {
  ($("dialog[open]") || document.body).append(statusBox);
  statusBox.classList.toggle("error", error);
  statusBox.textContent = text;
  statusBox.hidden = false;
}

async function submit(form, button) {
  if (submitting) return;
  const data = new FormData(form, button);
  data.set("action", form.dataset.action);
  const file = data.get("file");
  if (file?.size > 25 * 1024 * 1024) return feedback("Choose a CSV up to 25 MB.", true);
  submitting = true;
  feedback(file ? "Analyzing logs…" : "Updating analysis…");
  try {
    const result = await fetch("/workspace", {
      method:"POST", headers:{"X-CyberTrace-Action":"1"}, body:data
    });
    if (!result.ok) {
      feedback(result.status === 400 ? await result.text() : result.status === 413 ?
        "Choose a CSV up to 25 MB." : "The update failed. Please try again.", true);
      submitting = false;
      return;
    }
    location.assign((await result.json()).url);
  } catch {
    feedback("Could not reach CyberTrace. Check your connection and retry.", true);
    submitting = false;
  }
}

document.addEventListener("submit", event => {
  event.preventDefault();
  submit(event.target, event.submitter || undefined);
});
function openDialog(id) {
  $("dialog[open]")?.close();
  statusBox.hidden = true;
  document.getElementById(id).showModal();
}
function toggleMenu(open) {
  const mobile = matchMedia("(max-width:980px)").matches;
  document.body.classList.toggle("open", mobile && open);
  $("#shade").hidden = !(mobile && open);
  $("#menu").setAttribute("aria-expanded", String(mobile ? open : !document.body.classList.contains("compact")));
  if (mobile && open) $("#sidebar a").focus();
}
if ($("#menu")) {
  try { document.body.classList.toggle("compact", localStorage.getItem("ct-compact")==="true"); } catch {}
  toggleMenu(false);
  $("#menu").onclick = () => {
    if (!matchMedia("(max-width:980px)").matches) {
      const compact = document.body.classList.toggle("compact");
      try { localStorage.setItem("ct-compact", compact); } catch {}
    }
    toggleMenu(true);
  };
  $("#shade").onclick = () => toggleMenu(false);
  matchMedia("(max-width:980px)").addEventListener("change", () => toggleMenu(false));
}
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && document.body.classList.contains("open")) {
    toggleMenu(false);
    $("#menu").focus();
  }
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k" && $("#search")) {
    event.preventDefault();
    openDialog("search");
  }
});
document.addEventListener("click", event => {
  const target = event.target;
  const opener = target.closest("[data-open]");
  if (opener) openDialog(opener.dataset.open);
  if (target.closest("[data-close]")) target.closest("dialog").close();
  if (target.closest("[data-clear]")) {
    const form = document.createElement("form");
    form.dataset.action = "clear";
    submit(form);
  }
  for (const filter of document.querySelectorAll(".filter[open]")) {
    if (!filter.contains(target)) filter.open = false;
  }
  if (target.matches(".toggle-all")) {
    const options = Array.from(target.parentElement.querySelectorAll("input"));
    const select = !options.every(item => item.checked);
    for (const option of options) option.checked = select;
    options[0]?.dispatchEvent(new Event("change",{bubbles:true}));
  }
  if (target.id === "auto") {
    for (const select of target.form.querySelectorAll("select")) select.value = "";
  }
});
document.querySelectorAll(".filter").forEach(filter => filter.addEventListener("change", () => {
  const label = filter.querySelector("summary").firstChild;
  label.textContent = label.textContent.split("·")[0]+"· "+filter.querySelectorAll(":checked").length+" ";
}));
$("#search input")?.addEventListener("input", event => {
  for (const link of document.querySelectorAll("#search .choices a")) {
    link.hidden = !link.textContent.toLowerCase().includes(event.target.value.toLowerCase().trim());
  }
});
$("#upload input")?.addEventListener("change", event => {
  $(".drop strong").textContent = event.target.files[0]?.name || "Drop your CSV here or browse";
});
$("#pick-case")?.addEventListener("change", event => {
  const url = new URL(location.href);
  url.searchParams.set("case", event.target.value);
  location.assign(url);
});
function revealStep() {
  const step = document.getElementById(location.hash.slice(1));
  if (step?.matches("details.entry")) {
    step.open = true;
    step.scrollIntoView();
  }
}
revealStep();
window.addEventListener("hashchange", revealStep);
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});
for (const th of document.querySelectorAll("th")) {
  const button = document.createElement("button");
  button.textContent = th.textContent;
  button.title = "Sort visible rows";
  th.replaceChildren(button);
  button.onclick = () => {
    const tbody = th.closest("table").tBodies[0];
    if (tbody.rows.length < 2) return;
    const direction = th.getAttribute("aria-sort")==="ascending" ? -1 : 1;
    for (const col of th.parentElement.cells) col.removeAttribute("aria-sort");
    th.setAttribute("aria-sort",direction===1?"ascending":"descending");
    const value = row => row.cells[th.cellIndex].innerText.trim();
    const collator = new Intl.Collator(undefined,{numeric:true});
    tbody.append(...Array.from(tbody.rows).sort((a,b) => direction * collator.compare(value(a),value(b))));
  };
}

// Draw only aggregated counts. A horizontal tangent at each sample avoids overshoot.
function drawSeries(svg, id, values, left, top, right, bottom, max, color, stroke, opacity) {
  const points = values.map((v,i) => [
    left+(right-left)*i/(values.length-1), bottom-(bottom-top)*v/max
  ]);
  let path = "M"+points[0];
  for (let i=1; i<points.length; i++) {
    const [x,y] = points[i], [a,b] = points[i-1], dx = (x-a)*0.34;
    path += " C"+[a+dx,b,x-dx,y,x,y].join(" ");
  }
  svg.insertAdjacentHTML("beforeend", `
    <defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1">
      <stop stop-color="${color}" stop-opacity="${opacity}"/><stop offset="1" stop-color="${color}" stop-opacity="0.02"/>
    </linearGradient></defs>
    <path d="${path} L${right},${bottom} L${left},${bottom}Z" fill="url(#${id})"/>
    <path d="${path}" stroke="${color}" stroke-width="${stroke}" fill="none" stroke-linecap="round" vector-effect="non-scaling-stroke"/>`);
}
const plot = $(".plot");
if (plot) {
  const all = JSON.parse(plot.dataset.series);
  const legend = Array.from(document.querySelectorAll(".legend button"));
  const chart = $(".plot svg"), tooltip = $(".plot output");
  const stages = Array.from(document.querySelectorAll(".stage"));
  let stageIndex = -1, timer = null;
  function markStage() {
    const marker = $(".marker");
    if (stageIndex === -1) {
      marker.setAttribute("visibility","hidden");
      return;
    }
    const {labels,minutes} = all[Number($("#interval").value)];
    const slot = Math.floor(Number(stages[stageIndex].dataset.offset)/(60*minutes));
    const x = Number(marker.dataset.left) + Number(marker.dataset.width)*slot/Math.max(1,labels.length-1);
    marker.setAttribute("visibility","visible");
    marker.setAttribute("transform","translate("+x+" 0)");
  }
  function showStage(position) {
    stageIndex = position;
    stages.forEach((stage,i) => {
      stage.classList.toggle("active", i===position);
      stage.classList.toggle("upcoming", position>=0 && i>position);
    });
    markStage();
    if (position<0) return;
    const current = stages[position];
    const {count,confidence} = current.dataset;
    $("#stage-summary").textContent = [
      "Stage "+(position+1)+" of "+stages.length, current.querySelector("strong").textContent,
      current.querySelector("time").textContent, count+(count==="1"?" event":" events"),
      confidence+"% confidence"
    ].join("  ·  ");
    $("#previous").disabled = position===0;
    $("#next").disabled = position===stages.length-1;
  }
  function play(running) {
    clearInterval(timer);
    timer = null;
    const last = stageIndex===stages.length-1;
    $("#pause").setAttribute("aria-label", running ? "Pause replay" : last ? "Restart replay" : "Resume replay");
    $("#pause path").setAttribute("d", running ? "M8 5v14M16 5v14" : "M6 4 20 12 6 20Z");
    if (running) timer = setInterval(() => {
      if (stageIndex === stages.length-1) return play(false);
      showStage(stageIndex+1);
      if (stageIndex === stages.length-1) play(false);
    }, 3500);
  }
  if (stages.length) {
    $("#play").onclick = () => {
      $("#play").hidden = true;
      $("#replay").hidden = false;
      showStage(0);
      play(stages.length>1);
      $("#pause").focus({preventScroll:true});
      $("#replay").scrollIntoView({block:"nearest"});
    };
    $("#pause").onclick = () => {
      if (!timer && stageIndex===stages.length-1) showStage(0);
      play(!timer);
    };
    $("#previous").onclick = () => { showStage(stageIndex-1); play(false); };
    $("#next").onclick = () => { showStage(stageIndex+1); play(false); };
    $("#stop").onclick = () => {
      play(false);
      showStage(-1);
      $("#replay").hidden = true;
      $("#play").hidden = false;
      $("#play").focus({preventScroll:true});
    };
  }
  let index = 0, inspect;
  const series = row => row.length === 1 ? [row[0],row[0]] : row;
  document.querySelectorAll(".spark").forEach((svg,i) => {
    const values = all[0].counts[i], step = Math.max(1, Math.ceil(values.length/22));
    const bins = [];
    for (let j=0; j<values.length; j+=step) bins.push(values.slice(j,j+step).reduce((a,b) => a+b,0));
    drawSeries(svg,"spark"+i,series(bins),0,2,96,32,Math.max(1,...bins),"currentColor",1.8,0.26);
  });
  function draw() {
    const {labels,counts} = all[Number($("#interval").value)];
    const width = plot.clientWidth, height = plot.clientHeight;
    const visible = legend.map(b => b.getAttribute("aria-pressed")==="true");
    const peak = Math.max(4,...counts.slice(0,2).flatMap((row,i) => visible[i]?row:[]));
    const step = Math.ceil(peak/4), max = step*4;
    const left = 14 + String(max).length*7, right = width-14, bottom = height-23;
    const text = (x,y,label,anchor="end") => `<text x="${x}" y="${y}" text-anchor="${anchor}">${label}</text>`;
    let grid = "";
    for (let j=0;j<=4;j++) {
      const y = bottom-(bottom-8)*j/4;
      grid += `<path d="M${left} ${y}H${right}" stroke="#e1e7f1" stroke-dasharray="${j?'4 4':'none'}"/>` + text(left-11,y+4,j*step);
    }
    const ticks = Math.min(labels.length-1,Math.max(1,Math.floor((right-left)/(labels[0].length>5?125:72))));
    for (let i=0;i<=ticks;i++) {
      const pos = Math.round((labels.length-1)*i/(ticks || 1));
      grid += text(left+(right-left)*pos/(labels.length-1 || 1),height-2,labels[pos],i===0?"start":i===ticks?"end":"middle");
    }
    chart.innerHTML = grid;
    ["#3474f4","#f28a32"].forEach((color,i) => {
      if (visible[i]) drawSeries(chart,"trend"+i,series(counts[i]),left,8,right,bottom,max,color,2.25,i?0.18:0.29);
    });
    chart.insertAdjacentHTML("beforeend",`<g class="cursor"></g>
      <g class="marker" data-left="${left}" data-width="${right-left}">
        <path d="M0 8V${bottom}" stroke="#7445da" stroke-width="2" stroke-dasharray="4 3"/>
        <circle cx="0" cy="8" r="4" fill="#7445da"/>
      </g>`);
    markStage();
    tooltip.hidden = true;
    inspect = pos => {
      index = Math.min(labels.length-1, Math.max(0,Math.round(pos)));
      const x = left+index*(right-left)/(labels.length-1 || 1);
      $(".cursor").innerHTML = `<path d="M${x} 8V${bottom}" stroke="#8298bc" stroke-dasharray="3 3"/>`;
      tooltip.textContent = labels[index]+"\n"+counts[0][index]+" events\n"+counts[1][index]+" detections"
        +(document.body.classList.contains("presenting") ? "" : "\nSelect to inspect");
      tooltip.hidden = false;
      tooltip.style.left = (x+tooltip.offsetWidth+12>width?x-tooltip.offsetWidth-10:x+10)+"px";
    };
    plot.onpointermove = event => inspect((event.clientX-plot.getBoundingClientRect().left-left)/(right-left)*(labels.length-1));
  }
  if (!document.body.classList.contains("presenting")) {
    plot.setAttribute("aria-label", plot.getAttribute("aria-label")+" Press Enter to view events in the selected interval.");
    plot.onclick = event => {
      if (event.detail) plot.onpointermove(event);
      const form = document.createElement("form");
      form.dataset.action = "interval";
      for (const [name,value] of Object.entries({series:$("#interval").value,index})) {
        const field = document.createElement("input");
        field.name = name;
        field.value = value;
        form.append(field);
      }
      submit(form);
    };
  }
  for (const button of legend) button.onclick = () => {
    const pressed = button.getAttribute("aria-pressed")==="true";
    button.setAttribute("aria-pressed",!pressed);
    if (!legend.some(b => b.getAttribute("aria-pressed")==="true")) legend.find(b => b!==button).setAttribute("aria-pressed","true");
    draw();
  };
  plot.onkeydown = event => {
    if (event.key==="Enter") plot.click();
    if (["ArrowLeft","ArrowRight"].includes(event.key)) {
      event.preventDefault();
      inspect(index+(event.key==="ArrowLeft"?-1:1));
    }
  };
  plot.onfocus = () => inspect(index);
  plot.onpointerleave = plot.onblur = () => {
    tooltip.hidden = true;
    $(".cursor").replaceChildren();
  };
  $("#interval").onchange = draw;
  draw();
  new ResizeObserver(draw).observe(plot);
}
