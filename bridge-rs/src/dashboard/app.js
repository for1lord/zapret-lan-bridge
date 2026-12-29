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

  function size(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024) return value + " Б";
    if (value < 1024 * 1024) return (value / 1024).toFixed(1) + " КБ";
    return (value / (1024 * 1024)).toFixed(1) + " МБ";
  }

  async function getJson(url, options) {
    const response = await fetch(url, { cache: "no-store", ...options });
    if (!response.ok && (!options || !options.method))
      throw new Error("HTTP " + response.status);
    return response.json();
  }
  function dot(id, up, detail = "") {
    for (const node of [byId(id), ...$all(`[data-mirror="${id}"]`)]) {
      if (!node) continue;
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
      const peerList = byId("peer-requests");
      if (peerList) {
        const peers = Array.isArray(stats.peers) ? stats.peers : [];
        peerList.replaceChildren();
        if (!peers.length) {
          const item = document.createElement("li");
          item.textContent = "Пока нет запросов через шлюз";
          peerList.append(item);
        }
        for (const peer of peers.slice(0, 12)) {
          const item = document.createElement("li");
          const reply =
            {
              tunnel: "шлюз открыл туннель",
              plain: "обычный HTTP",
              blocked: "403: адрес заблокирован шлюзом",
              unreachable: "502: шлюз не достучался до сайта",
              bad_request: "400: некорректный запрос",
            }[peer.reply] || peer.reply || "";
          item.textContent =
            peer.host + " · " + peer.client + " · " + peer.count + "× · " +
            (peer.routed ? "через прокси" : "напрямую") +
            " · ушло " + size(peer.bytes_up) + ", вернулось " + size(peer.bytes_down) +
            (peer.active ? " · активно " + peer.active : "") +
            (reply ? " · " + reply : "") +
            " · " + peer.last_seen_secs + " с назад";
          peerList.append(item);
        }
      }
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

  // Unified runtime component switches in the sidebar (loopback PC only).
  const componentsRoot = byId("components-sidebar");
  const canEditComponents =
    componentsRoot && componentsRoot.dataset.canEdit === "true";
  const componentToggles = $all("[data-component-toggle]");
  let componentsBusy = false;
  function setComponentsBusy(busy) {
    componentsBusy = busy;
    componentToggles.forEach((input) => {
      input.disabled = !canEditComponents || busy;
    });
  }
  function setComponentsStatus(message) {
    for (const id of ["components-status", "sidebar-components-status"]) {
      const node = byId(id);
      if (node) node.textContent = message;
    }
  }
  function renderComponents(components) {
    for (const component of components || []) {
      for (const toggle of $all(`[data-component-toggle="${component.id}"]`)) {
        toggle.checked = !!component.enabled;
      }
      const detail = componentsRoot
        ? componentsRoot.querySelector(`[data-component-detail="${component.id}"]`)
        : null;
      const row = componentsRoot
        ? componentsRoot.querySelector(`[data-component-row="${component.id}"]`)
        : null;
      const sidebarRow = document.querySelector(
        `[data-sidebar-service="${component.id}"]`,
      );
      if (detail) {
        detail.textContent = component.detail || component.endpoint || "";
        detail.title = component.error || component.detail || "";
      }
      if (row) {
        row.classList.toggle("is-on", !!component.enabled && !!component.active);
        row.classList.toggle("is-off", !component.enabled);
        row.classList.toggle("is-error", !!component.enabled && !component.active);
      }
      if (sidebarRow) {
        sidebarRow.classList.toggle("is-off", !component.enabled);
        sidebarRow.classList.toggle(
          "has-error",
          !!component.enabled && !component.active,
        );
        sidebarRow.title = component.detail || component.endpoint || "";
      }
    }
  }
  async function loadComponents() {
    if (!canEditComponents || componentsBusy) return;
    try {
      const data = await getJson("/api/components");
      if (data.ok) renderComponents(data.components || []);
    } catch (_) {
      setComponentsStatus("Не удалось получить состояние компонентов.");
    }
  }
  if (canEditComponents) {
    void loadComponents();
    setInterval(() => {
      void loadComponents();
    }, 5000);
    componentToggles.forEach((input) => {
      input.addEventListener("change", async () => {
        const id = input.dataset.componentToggle;
        const enabled = input.checked;
        setComponentsBusy(true);
        setComponentsStatus("Применяем изменение…");
        try {
          const res = await getJson("/api/components", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id, enabled }),
          });
          if (res.components) renderComponents(res.components);
          setComponentsStatus(res.message || (res.ok ? "Готово." : "Ошибка."));
          notify(res.ok ? "Компонент обновлён" : "Ошибка применения");
        } catch (_) {
          input.checked = !enabled;
          for (const toggle of $all(`[data-component-toggle="${id}"]`)) {
            toggle.checked = !enabled;
          }
          setComponentsStatus("Не удалось изменить компонент.");
        } finally {
          setComponentsBusy(false);
        }
      });
    });
  }

  async function readRules() {
    try {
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
      return true;
    } catch (_) {
      return false;
    }
  }
  const status = byId("rule-status");
  readRules().then((ok) => {
    status.textContent = ok ? "" : "Не удалось загрузить правила.";
  });
  setInterval(() => {
    void readRules();
  }, 10000);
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

  // Zapret Control Center (loopback 127.0.0.1 only)
  const zcRoot = byId("zapret-center");
  if (zcRoot && byId("zc-settings-form")) {
    const zcTabs = $all("[data-zctab]");
    zcTabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        const target = tab.dataset.zctab;
        zcTabs.forEach((t) => {
          const active = t.dataset.zctab === target;
          t.setAttribute("aria-selected", String(active));
          const pane = byId("zc-pane-" + t.dataset.zctab);
          if (pane) pane.hidden = !active;
        });
      });
    });

    const renderServiceBadge = (active, strategy, enabled) => {
      const badge = byId("zc-service-badge");
      if (!badge) return;
      badge.classList.toggle("online", !!active);
      badge.textContent = !enabled
        ? "Zapret выключен"
        : active
          ? strategy
            ? "Активна: " + strategy
            : "Zapret запущен"
          : "Zapret не запущен";
    };

    const populateFakes = (fakes) => {
      if (!fakes) return;
      const selDiscord = byId("zc-fake-discord");
      const selGame = byId("zc-fake-game");
      const list = byId("zc-blob-list");
      selDiscord.replaceChildren();
      selGame.replaceChildren();
      list.replaceChildren();

      for (const blob of fakes.available || []) {
        const optD = document.createElement("option");
        optD.value = blob.filename;
        optD.textContent = blob.filename + " (" + blob.size + " Б)";
        if (fakes.active_discord_udp === blob.filename) optD.selected = true;
        selDiscord.append(optD);

        const optG = document.createElement("option");
        optG.value = blob.filename;
        optG.textContent = blob.filename + " (" + blob.size + " Б)";
        if (fakes.active_game_udp === blob.filename) optG.selected = true;
        selGame.append(optG);

        const li = document.createElement("li");
        const nameSpan = document.createElement("span");
        nameSpan.textContent = blob.filename;
        const metaSpan = document.createElement("span");
        metaSpan.textContent = blob.size + " Б · " + blob.sha256_short;
        li.append(nameSpan, metaSpan);
        list.append(li);
      }
      if (!(fakes.available || []).length) {
        const li = document.createElement("li");
        li.textContent = "Шаблоны .bin не найдены в папке bin/";
        list.append(li);
      }
    };

    const renderDiagnostics = (items) => {
      const box = byId("zc-diag-results");
      if (!box) return;
      box.replaceChildren();
      for (const item of items || []) {
        const row = document.createElement("div");
        row.className = "zc-diag-row";
        const head = document.createElement("div");
        head.className = "zc-diag-head";
        const pill = document.createElement("span");
        const cls =
          item.level === "ok" ? "ok" : item.level === "warn" ? "warn" : "err";
        pill.className = "zc-pill " + cls;
        pill.textContent =
          item.level === "ok" ? "OK" : item.level === "warn" ? "WARN" : "ERR";
        const title = document.createElement("span");
        title.textContent = item.title;
        head.append(pill, title);
        const detail = document.createElement("span");
        detail.className = "hint";
        detail.textContent = item.detail;
        row.append(head, detail);
        box.append(row);
      }
    };

    async function loadZapretConfig() {
      const msg = byId("zc-settings-status");
      try {
        const data = await getJson("/api/zapret/config");
        renderServiceBadge(
          data.service_active,
          data.active_strategy,
          data.zapret_enabled,
        );
        const firewallBtn = byId("zc-btn-firewall");
        if (firewallBtn && data.http_port) {
          firewallBtn.textContent =
            "Открыть порты " +
            data.http_port +
            "/" +
            data.socks5_port +
            "/" +
            data.telegram_port;
        }

        const stratSel = byId("zc-strategy");
        const ytSel = byId("zc-youtube-strategy");
        stratSel.replaceChildren();
        ytSel.replaceChildren();
        const sameOpt = document.createElement("option");
        sameOpt.value = "";
        sameOpt.textContent = "Как основная стратегия";
        ytSel.append(sameOpt);
        const chosen =
          data.settings.selected_strategy || data.active_strategy || "";
        const chosenYt = data.settings.youtube_strategy || "";
        for (const name of data.strategies || []) {
          const opt = document.createElement("option");
          opt.value = name;
          opt.textContent = name;
          if (name === chosen) opt.selected = true;
          stratSel.append(opt);
          const ytOpt = document.createElement("option");
          ytOpt.value = name;
          ytOpt.textContent = name;
          if (name === chosenYt) ytOpt.selected = true;
          ytSel.append(ytOpt);
        }
        if (!chosenYt) sameOpt.selected = true;

        byId("zc-ipset-mode").value = data.settings.ipset_mode || "loaded";
        byId("zc-youtube-ws").checked = !!data.settings.youtube_ws_enabled;
        byId("zc-google-narrow").checked = !!data.settings.google_narrow_mode;
        if (byId("zc-hostlist-auto")) {
          byId("zc-hostlist-auto").checked =
            data.settings.hostlist_auto_enabled !== false;
        }
        if (byId("zc-domain-tracking")) {
          byId("zc-domain-tracking").checked =
            data.settings.domain_tracking_enabled === true;
          byId("zc-warn-tls").checked =
            data.settings.warn_on_tls_risky_strategy !== false;
          const risk = byId("zc-tls-risk");
          if (risk) {
            risk.textContent = data.tls_risk || "";
            risk.hidden = !data.tls_risk;
          }
        }
        if (byId("zc-pc-proxy")) {
          byId("zc-pc-proxy").checked = !!data.pc_proxy_enabled;
        }
        if (byId("zc-pc-proxy-url") && data.pc_proxy_pac_url) {
          byId("zc-pc-proxy-url").textContent = data.pc_proxy_pac_url;
        }
        const pcHint = byId("zc-pc-proxy-hint");
        if (pcHint) {
          pcHint.textContent = data.pc_proxy_active
            ? "PAC Windows: " + data.pc_proxy_pac_url
            : data.pc_proxy_enabled
              ? "Флаг включён, но Windows ещё не применил PAC (" +
                data.pc_proxy_pac_url +
                "). Сохраните настройки ещё раз."
              : "Windows подключается напрямую, без PAC.";
        }
        // 127.0.0.1 looks wrong next to a LAN IP, so spell out that it is the PC's own loopback
        // and that the same PAC is reachable on the LAN address as well.
        const autoState = byId("zc-autostart-state");
        if (autoState) {
          autoState.textContent = data.autostart_enabled
            ? "Автозапуск включён."
            : "Автозапуск выключен.";
        }
        if (byId("zc-btn-autostart")) {
          byId("zc-btn-autostart").hidden = !!data.autostart_enabled;
        }
        const pcLan = byId("zc-pc-proxy-lan");
        if (pcLan) {
          const lan = data.pc_proxy_lan_url;
          pcLan.textContent = lan
            ? "PAC для телефона и ТВ: " + lan
            : "";
        }
        byId("zc-game-mode").value = data.settings.game_filter_mode || "all";
        byId("zc-game-tcp").value =
          data.settings.game_tcp_ports || "1024-65535";
        byId("zc-game-udp").value =
          data.settings.game_udp_ports || "1024-65535";

        populateFakes(data.fakes);
        renderDiagnostics(data.diagnostics);
      } catch (_) {
        if (msg)
          msg.textContent = "Не удалось загрузить конфигурацию Zapret.";
      }
    }
    void loadZapretConfig();

    const videoButton = byId("zc-video-action");
    const videoStatus = byId("zc-video-status");
    const videoBar = byId("zc-video-progress");
    let videoTimer;
    let videoRunning = false;
    async function syncVideo(action) {
      clearTimeout(videoTimer);
      videoButton.disabled = true;
      try {
        const result = await getJson("/api/zapret/youtube", action ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action }),
        } : undefined);
        byId("zc-video").hidden = false;
        if (result.ok === false) {
          videoStatus.textContent = result.message;
          if (!videoRunning) return;
        } else {
          const finished = videoRunning && !result.running;
          videoRunning = result.running;
          videoButton.textContent = videoRunning ? "Остановить подбор" : "Подобрать для YouTube";
          videoBar.hidden = !videoRunning;
          videoBar.max = result.total || 1;
          videoBar.value = result.index;
          const count = videoRunning && result.index ? result.index + " из " + result.total + " · " : "";
          videoStatus.textContent = result.stopping ? "Останавливаем подбор…" : count + result.message;
          for (const id of ["zc-strategy", "zc-youtube-strategy", "zc-btn-save-only", "zc-btn-apply", "zc-btn-stop"]) {
            byId(id).disabled = videoRunning;
          }
          if (finished && result.winner) {
            byId("zc-youtube-strategy").value =
              result.winner === byId("zc-strategy").value ? "" : result.winner;
          }
          if (finished) {
            const data = await getJson("/api/zapret/config");
            renderServiceBadge(data.service_active, data.active_strategy, data.zapret_enabled);
          }
        }
      } catch {
        videoStatus.textContent = "Нет связи с панелью. Проверяем состояние…";
        if (action) videoRunning = true;
      } finally {
        videoButton.disabled = false;
        if (videoRunning) videoTimer = setTimeout(() => syncVideo(), 1200);
      }
    }
    videoButton.addEventListener("click", () => syncVideo(videoRunning ? "stop" : "start"));
    void syncVideo();

    byId("zc-preset-default").addEventListener("click", () => {
      byId("zc-game-tcp").value = "1024-65535";
      byId("zc-game-udp").value = "1024-65535";
      notify("Подставлен полный диапазон 1024-65535");
    });
    byId("zc-preset-rtmp").addEventListener("click", () => {
      byId("zc-game-tcp").value = "1024-1934,1936-65535";
      byId("zc-game-udp").value = "1024-65535";
      notify("Порт RTMP 1935 исключён из TCP");
    });

    async function submitZapretSettings(applyService) {
      const msg = byId("zc-settings-status");
      const btnApply = byId("zc-btn-apply");
      const btnSave = byId("zc-btn-save-only");
      btnApply.disabled = true;
      btnSave.disabled = true;
      msg.textContent = applyService
        ? "Применяем настройки Zapret…"
        : "Сохраняем профиль…";
      try {
        const payload = {
          apply_service: applyService,
          pc_proxy_enabled: byId("zc-pc-proxy")
            ? byId("zc-pc-proxy").checked
            : null,
          settings: {
            selected_strategy: byId("zc-strategy").value,
            youtube_strategy: byId("zc-youtube-strategy").value,
            ipset_mode: byId("zc-ipset-mode").value,
            youtube_ws_enabled: byId("zc-youtube-ws").checked,
            google_narrow_mode: byId("zc-google-narrow").checked,
            hostlist_auto_enabled: byId("zc-hostlist-auto")
              ? byId("zc-hostlist-auto").checked
              : true,
            warn_on_tls_risky_strategy: byId("zc-warn-tls").checked,
            domain_tracking_enabled: byId("zc-domain-tracking")
              ? byId("zc-domain-tracking").checked
              : false,
            game_filter_mode: byId("zc-game-mode").value,
            game_tcp_ports: byId("zc-game-tcp").value.trim(),
            game_udp_ports: byId("zc-game-udp").value.trim(),
          },
        };
        const res = await getJson("/api/zapret/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        msg.textContent = res.message || "Готово";
        notify(res.ok ? "Настройки сохранены" : "Ошибка применения");
        await loadZapretConfig();
      } catch (_) {
        msg.textContent = "Сбой запроса к /api/zapret/config.";
      } finally {
        btnApply.disabled = false;
        btnSave.disabled = false;
      }
    }

    byId("zc-settings-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      void submitZapretSettings(true);
    });
    byId("zc-btn-save-only").addEventListener("click", () => {
      void submitZapretSettings(false);
    });
    byId("zc-btn-stop").addEventListener("click", async () => {
      const msg = byId("zc-settings-status");
      const btn = byId("zc-btn-stop");
      btn.disabled = true;
      msg.textContent = "Выключаем Zapret…";
      try {
        const res = await getJson("/api/components", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: "zapret", enabled: false }),
        });
        if (res.components) renderComponents(res.components);
        msg.textContent = res.message || "Zapret выключен.";
        notify(res.ok ? "Zapret выключен" : "Проверьте сообщение");
        await loadZapretConfig();
      } catch (_) {
        msg.textContent = "Не удалось выключить Zapret.";
      } finally {
        btn.disabled = false;
      }
    });

    byId("zc-btn-fakes-save").addEventListener("click", async () => {
      const msg = byId("zc-fakes-status");
      const btn = byId("zc-btn-fakes-save");
      btn.disabled = true;
      msg.textContent = "Заменяем шаблоны и применяем…";
      try {
        const res = await getJson("/api/zapret/fakes", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            discord_udp: byId("zc-fake-discord").value,
            game_udp: byId("zc-fake-game").value,
            restart_service: true,
          }),
        });
        msg.textContent = res.message;
        if (res.fakes) populateFakes(res.fakes);
        notify(res.ok ? "Шаблоны обновлены" : "Проверьте сообщение");
      } catch (_) {
        msg.textContent = "Ошибка замены шаблонов.";
      } finally {
        btn.disabled = false;
      }
    });

    byId("zc-btn-probe").addEventListener("click", async () => {
      const btn = byId("zc-btn-probe");
      const box = byId("zc-probe-results");
      btn.disabled = true;
      box.replaceChildren();
      const waitP = document.createElement("p");
      waitP.className = "hint";
      waitP.textContent = "Выполняется прямой TCP/TLS-опрос узлов (до 4 сек)…";
      box.append(waitP);
      try {
        const res = await getJson("/api/zapret/probe", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        box.replaceChildren();
        for (const item of res.results || []) {
          const row = document.createElement("div");
          row.className = "zc-probe-row";
          const left = document.createElement("div");
          const strong = document.createElement("strong");
          strong.textContent = item.name + " ";
          const code = document.createElement("code");
          code.textContent = item.host;
          left.append(strong, code);
          const pill = document.createElement("span");
          pill.className = "zc-pill " + (item.ok ? "ok" : "err");
          pill.textContent = item.status + " · " + item.latency_ms + " мс";
          row.append(left, pill);
          box.append(row);
        }
      } catch (_) {
        box.replaceChildren();
        const errP = document.createElement("p");
        errP.className = "hint";
        errP.textContent = "Не удалось выполнить проверку соединений.";
        box.append(errP);
      } finally {
        btn.disabled = false;
      }
    });

    byId("zc-btn-diag").addEventListener("click", async () => {
      const btn = byId("zc-btn-diag");
      btn.disabled = true;
      try {
        const data = await getJson("/api/zapret/config");
        renderDiagnostics(data.diagnostics);
        notify("Диагностика обновлена");
      } catch (_) {
        notify("Ошибка обновления диагностики");
      } finally {
        btn.disabled = false;
      }
    });

    $all("[data-zctool]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const action = btn.dataset.zctool;
        const msg = byId("zc-tools-status");
        btn.disabled = true;
        msg.textContent = "Выполняется операция…";
        try {
          const res = await getJson("/api/zapret/tools", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action }),
          });
          msg.textContent = res.message;
          notify(res.ok ? "Операция выполнена" : "Проверьте статус");
          await loadZapretConfig();
        } catch (_) {
          msg.textContent = "Ошибка выполнения операции.";
        } finally {
          btn.disabled = false;
        }
      });
    });
  }
})();
