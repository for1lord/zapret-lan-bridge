(() => {
  "use strict";
  const byId = (id) => document.getElementById(id);
  const $all = (sel) => [...document.querySelectorAll(sel)];
  let toastTimer;
  const notify = (message) => {
    const toast = byId("toast");
    toast.textContent = message;
    toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toast.hidden = true;
    }, 2800);
  };
  async function copy(text) {
    if (!text) return;
    try {
      // Plain HTTP over LAN may not expose navigator.clipboard.
      if (navigator.clipboard) {
        try {
          await navigator.clipboard.writeText(text);
          notify("Скопировано");
          return;
        } catch (_) {
          /* try the LAN fallback */
        }
      }
      const previous = document.activeElement;
      const input = document.createElement("textarea");
      input.value = text;
      input.readOnly = true;
      input.style.cssText =
        "position:fixed;inset:0 auto auto 0;opacity:0;pointer-events:none";
      document.body.append(input);
      try {
        input.select();
        input.setSelectionRange(0, text.length);
        if (document.execCommand("copy")) {
          notify("Скопировано");
          return;
        }
      } finally {
        input.remove();
        if (previous) previous.focus();
      }
    } catch (_) {
      /* offer manual copy as the last resort */
    }
    window.prompt("Скопируйте вручную:", text);
  }
  $all("[data-copy], [data-copy-link]").forEach((button) => {
    button.addEventListener("click", () => {
      const { copy: textId, copyLink } = button.dataset;
      void copy(
        textId
          ? byId(textId).textContent.trim()
          : byId(copyLink).getAttribute("href"),
      );
    });
  });

  const railLinks = $all(".rail-link");
  function highlightSection() {
    const active =
      railLinks.find((link) => link.hash === location.hash) || railLinks[0];
    railLinks.forEach((link) => {
      if (link === active) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    });
  }
  addEventListener("hashchange", highlightSection);
  highlightSection();

  const tabs = $all("[data-platform]");
  function choosePlatform(platform) {
    tabs.forEach((tab) => {
      const selected = tab.dataset.platform === platform;
      tab.setAttribute("aria-pressed", String(selected));
      byId(tab.getAttribute("aria-controls")).hidden = !selected;
    });
  }
  tabs.forEach((tab) =>
    tab.addEventListener("click", () => choosePlatform(tab.dataset.platform)),
  );
  if (
    /iPhone|iPad|iPod/.test(navigator.userAgent) ||
    (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1)
  )
    choosePlatform("ios");

  async function getJson(url, options) {
    const response = await fetch(url, { cache: "no-store", ...options });
    if (!response.ok && (!options || !options.method))
      throw new Error("HTTP " + response.status);
    return response.json();
  }
  function dot(id, up, detail = "") {
    for (const node of [byId(id), ...$all(`[data-mirror="${id}"]`)]) {
      node.classList.toggle("up", !!up);
      node.setAttribute("aria-label", up ? "Работает" : "Остановлен");
      node.title = detail || (up ? "Работает" : "Остановлен");
    }
  }
  function bytes(count) {
    const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let unit = 0;
    while (count >= 1024 && unit < units.length - 1) {
      count /= 1024;
      ++unit;
    }
    return (
      count.toFixed(unit === 0 ? 0 : unit === 1 ? 1 : 2) + " " + units[unit]
    );
  }
  function uptime(s) {
    const pad = (n) => String(n).padStart(2, "0");
    if (s < 60) return s + "с";
    if (s < 3600) return Math.floor(s / 60) + "м " + pad(s % 60) + "с";
    return (
      Math.floor(s / 3600) +
      "ч " +
      pad(Math.floor(s / 60) % 60) +
      "м " +
      pad(s % 60) +
      "с"
    );
  }
  async function readStatus() {
    const live = byId("live-status");
    try {
      const { contours, stats, update_version } = await getJson("/api/status");
      dot("cnt-zapret", contours.zapret_active, contours.zapret_strategy);
      dot("cnt-gateway", contours.gateway_active);
      dot("cnt-socks", contours.socks5_active);
      dot("cnt-tg", contours.tg_active);
      byId("stat-active").textContent = stats.active_connections;
      byId("stat-total").textContent = stats.total_connections;
      byId("stat-down").textContent = bytes(stats.bytes_remote_to_client);
      byId("stat-up").textContent = bytes(stats.bytes_client_to_remote);
      byId("stat-uptime").textContent = uptime(stats.uptime_seconds);
      byId("update-version").textContent = update_version || "";
      byId("update-banner").hidden = !update_version;
      live.textContent = "Панель на связи";
      live.classList.add("online");
    } catch (_) {
      live.textContent = "Нет связи";
      live.classList.remove("online");
    } finally {
      setTimeout(readStatus, 3000);
    }
  }
  void readStatus();

  async function readRules() {
    const lists = await getJson("/api/rules");
    for (const key of ["target", "exclude"]) {
      const list = byId("rules-" + key);
      list.replaceChildren();
      for (const domain of lists[key].length ? lists[key] : ["Нет правил"]) {
        const item = document.createElement("li");
        item.textContent = domain;
        list.append(item);
      }
    }
    byId("rules-list").hidden = false;
  }
  const status = byId("rule-status");
  readRules().then(
    () => {
      status.textContent = "";
    },
    () => {
      status.textContent = "Не удалось загрузить правила.";
    },
  );
  const form = byId("rule-form");
  if (form)
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const domain = byId("rule-domain");
      const button = form.querySelector("[type=submit]");
      if (button.disabled) return;
      const name = domain.value.trim();
      if (!name) {
        status.textContent = "Введите домен.";
        domain.focus();
        return;
      }
      button.disabled = true;
      status.textContent = "Сохраняем правило…";
      try {
        const result = await getJson("/api/rules", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ domain: name, mode: byId("rule-mode").value }),
        });
        status.textContent = result.message;
        if (result.ok) {
          domain.value = "";
          try {
            await readRules();
          } catch (_) {
            status.textContent = "Правило сохранено, но список не обновился.";
          }
        }
      } catch (_) {
        status.textContent = "Не удалось сохранить правило.";
      } finally {
        button.disabled = false;
      }
    });
})();
