import { CONFIG } from "./config.js";
import { esc, isValidOrderId } from "./security.js";

(() => {
  const PAGE_IDS = ["home", "scanner", "trust-faq", "pricing", "developers", "legal", "contact"];
  const PAGE_TITLES = {
    home: "Overview",
    scanner: "Document Check",
    "trust-faq": "Confidentiality",
    pricing: "Plans",
    developers: "Developers",
    legal: "Terms",
    contact: "Enterprise"
  };

  const I18N = {
    en: {
      dir: "ltr",
      nav_home: "Overview",
      nav_scanner: "Document Check",
      nav_security: "Confidentiality",
      nav_pricing: "Plans",
      nav_api: "Developers",
      nav_contact: "Enterprise",
      nav_scan_cta: "Check File",
      hero_title: "Protect secrets and client files before you share.",
      hero_desc: "Built for engineering teams, legal practices, and enterprises across the Gulf. Catch exposed API keys, credentials, client IDs, IBANs, and personal data in contracts, exports, and logs before sending.",
      hero_cta_scan: "Check a file for free",
      hero_cta_talk: "Request law firm / enterprise offer"
    },
    fr: {
      dir: "ltr",
      nav_home: "Aperçu",
      nav_scanner: "Vérification",
      nav_security: "Confidentialité",
      nav_pricing: "Offres",
      nav_api: "Développeurs",
      nav_contact: "Entreprise",
      nav_scan_cta: "Vérifier",
      hero_title: "Protégez vos secrets et dossiers clients avant partage.",
      hero_desc: "Conçu pour les équipes techniques, cabinets juridiques et entreprises du Golfe. Détectez clés API, identifiants, IBAN et données personnelles avant envoi.",
      hero_cta_scan: "Vérifier un fichier gratuitement",
      hero_cta_talk: "Demander une offre cabinet / entreprise"
    },
    ar: {
      dir: "rtl",
      nav_home: "نظرة عامة",
      nav_scanner: "فحص الملفات",
      nav_security: "السرية",
      nav_pricing: "الباقات",
      nav_api: "المطورون",
      nav_contact: "الشركات",
      nav_scan_cta: "افحص الآن",
      hero_title: "احمِ الأسرار وملفات الموكلين قبل مشاركتها.",
      hero_desc: "مصمم للفرق التقنية، مكاتب المحاماة، والشركات في الخليج. اكتشف مفاتيح API، كلمات السر، أرقام IBAN، والبيانات الشخصية في العقود والسجلات قبل الإرسال.",
      hero_cta_scan: "افحص ملفاً مجاناً",
      hero_cta_talk: "اطلب عرضاً لمكتب محاماة أو شركة"
    }
  };

  const PRESETS = {
    secrets: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nGITHUB_TOKEN=ghp_DUMMY_PLACEHOLDER_TOKEN_0123456789ABCD\nSTRIPE_KEY=sk_test_EXAMPLE_PLACEHOLDER_NOT_A_REAL_KEY",
    legal_export: "Annex A — Client Contact & Settlement Sheet\nCounsel Email: counsel@firm-example.ae\nDirect Phone: +971 50 482 9104\nSettlement IBAN: DE89370400440532013000",
    clean: "Memo: Final public briefing notes.\nStatus: Approved for external circulation."
  };

  let billingCycle = "monthly";
  let memoryAllowlist = [];
  let latestReport = null;
  let activeModalPlan = { key: "pro", label: "Pro" };
  let serverQuota = {
    plan: "free",
    limit: CONFIG.FREE_SCAN_LIMIT,
    used: 0,
    remaining: CONFIG.FREE_SCAN_LIMIT,
    requires_upgrade: false
  };

  const byId = (id) => document.getElementById(id);

  function showToast(msg, isError = false) {
    let box = byId("hsToastBox");
    if (!box) {
      box = document.createElement("div");
      box.id = "hsToastBox";
      document.body.appendChild(box);
    }
    box.className = isError
      ? "fixed bottom-5 right-5 z-[10000] max-w-sm rounded-xl border border-rose-500/50 bg-rose-950/95 px-4 py-3 text-xs font-medium text-rose-100 shadow-2xl"
      : "fixed bottom-5 right-5 z-[10000] max-w-sm rounded-xl border border-[#8B5CF6]/60 bg-[#12102B]/95 px-4 py-3 text-xs font-medium text-white shadow-2xl";
    box.textContent = msg;
    box.classList.remove("hidden");
    clearTimeout(box._t);
    box._t = setTimeout(() => box.classList.add("hidden"), 3500);
  }

  function getClientId() {
    try {
      let sid = localStorage.getItem(CONFIG.CLIENT_SID_KEY);
      if (!sid) {
        sid = "hs_" + Math.random().toString(36).slice(2, 12) + "_" + Date.now().toString(36);
        localStorage.setItem(CONFIG.CLIENT_SID_KEY, sid);
      }
      return sid;
    } catch {
      return "hs_ephemeral";
    }
  }

  function getSession() {
    try {
      const s = JSON.parse(localStorage.getItem(CONFIG.SESSION_KEY) || "null");
      if (!s || !s.access_token) return null;
      if (s.expires_at && Date.now() > Date.parse(s.expires_at)) {
        localStorage.removeItem(CONFIG.SESSION_KEY);
        return null;
      }
      return s;
    } catch {
      return null;
    }
  }

  function setSession(obj) {
    try {
      obj ? localStorage.setItem(CONFIG.SESSION_KEY, JSON.stringify(obj)) : localStorage.removeItem(CONFIG.SESSION_KEY);
    } catch {}
  }

  function setApiStatus(mode) {
    const dot = byId("apiModeDot");
    const txt = byId("apiModeText");
    const mob = byId("mobileApiStatusBadge");
    if (mode === "ok") {
      if (dot) dot.className = "h-2 w-2 rounded-full bg-[#A78BFA]";
      if (txt) txt.textContent = "Operational";
      if (mob) mob.textContent = "API Ready";
    } else {
      if (dot) dot.className = "h-2 w-2 rounded-full bg-[#FBBF24]";
      if (txt) txt.textContent = "API Standby";
      if (mob) mob.textContent = "API Standby";
    }
  }

  function refreshQuotaUi() {
    const sess = getSession();
    const badge = byId("navPlanBadge");
    const qBadge = byId("navFreeQuotaBadge");
    const status = byId("quotaStatusBadge");
    const msg = byId("freeQuotaMessage");
    const btnLabel = byId("scanActionLabel");
    const cancelBtn = byId("cancelSubBtn");
    const copyBtn = byId("copyTokenBtn");
    const verifyBtn = byId("verifySessionBtn");

    const plan = String(serverQuota.plan || (sess && sess.plan) || "free").toUpperCase();
    const lim = Number(serverQuota.limit ?? CONFIG.FREE_SCAN_LIMIT);
    const rem = Math.max(0, Number(serverQuota.remaining ?? lim));

    if (sess && sess.access_token && plan !== "FREE") {
      if (badge) badge.textContent = `${plan} Active`;
      if (qBadge) qBadge.textContent = `${rem} / ${lim} Left`;
      if (status) status.textContent = `${plan} TOKEN ACTIVE`;
      if (msg) msg.innerHTML = `Server-verified <strong>${esc(plan)}</strong> (${esc(sess.cycle || "monthly")}) &bull; <strong>${rem} of ${lim}</strong> checks remaining.`;
      if (btnLabel) btnLabel.textContent = rem > 0 ? `Run Check (${rem} left)` : "Quota Reached — Upgrade";
      cancelBtn?.classList.remove("hidden");
      copyBtn?.classList.remove("hidden");
      verifyBtn?.classList.remove("hidden");
      return;
    }

    if (badge) badge.textContent = "Free Plan";
    if (qBadge) qBadge.textContent = `${rem} / ${lim} Left`;
    if (status) status.textContent = "FREE PLAN QUOTA";
    if (msg) {
      msg.innerHTML = rem > 0
        ? `Server-enforced: <strong class="text-[#A78BFA]">${rem} of ${lim} free checks</strong> remaining.`
        : "Free 3-check server quota reached. Upgrade to continue.";
    }
    if (btnLabel) btnLabel.textContent = rem > 0 ? `Run Check (${rem} left)` : "Upgrade Plan";
    cancelBtn?.classList.add("hidden");
    copyBtn?.classList.add("hidden");
    verifyBtn?.classList.add("hidden");
  }

  async function apiFetch(path, options = {}) {
    const reqId = "req_" + Math.random().toString(16).slice(2, 10) + Date.now().toString(36).slice(-4);
    const headers = Object.assign(
      { "X-Request-Id": reqId, "X-Hushscope-Client-Id": getClientId() },
      options.headers || {}
    );
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Number(options.timeoutMs || 25000));
    try {
      return await fetch(`${CONFIG.API_BASE_URL}${path}`, Object.assign({}, options, { headers, signal: controller.signal }));
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new Error("Request timed out (API may be waking up). Please retry.");
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async function syncQuotaFromServer() {
    const sess = getSession();
    const headers = { "X-Hushscope-Client-Id": getClientId() };
    if (sess && sess.access_token) headers["Authorization"] = `Bearer ${sess.access_token}`;
    try {
      const res = await apiFetch("/quota/status", { method: "GET", headers });
      if (!res.ok) throw new Error("quota status");
      serverQuota = await res.json();
      setApiStatus("ok");
    } catch {
      setApiStatus("standby");
    }
    refreshQuotaUi();
  }

  function applyLanguage(lang) {
    const dict = I18N[lang] || I18N.en;
    document.documentElement.lang = lang;
    document.documentElement.dir = dict.dir;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (dict[k]) el.textContent = dict[k];
    });
  }

  function showPage(pageId, updateHash = true) {
    const target = PAGE_IDS.includes(pageId) ? pageId : "home";
    document.querySelectorAll(".page-section").forEach((sec) => {
      sec.classList.toggle("hidden", sec.getAttribute("data-page-section") !== target);
    });
    document.querySelectorAll(".desktop-page-link").forEach((a) => {
      a.classList.toggle("nav-active", a.getAttribute("data-page") === target);
    });
    document.querySelectorAll(".mobile-dot").forEach((d, i) => {
      const active = PAGE_IDS[i] === target;
      d.classList.toggle("w-4", active);
      d.classList.toggle("w-2", !active);
      d.classList.toggle("bg-[#8B5CF6]", active);
      d.classList.toggle("bg-[#2A255A]", !active);
    });
    const mobTitle = byId("mobileCurrentSectionTitle");
    if (mobTitle) mobTitle.textContent = PAGE_TITLES[target] || "Overview";
    byId("mobileNavDrawer")?.classList.add("hidden");
    if (updateHash) {
      try {
        history.replaceState(null, "", `#${target}`);
      } catch {
        location.hash = target;
      }
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function renderReport(data, modeLabel) {
    latestReport = data;
    const summary = data.summary || {};
    const c = summary.counts || { critical: 0, high: 0, medium: 0, low: 0 };
    byId("sumRisk").textContent = (summary.risk_level || "none").toUpperCase();
    byId("sumCritical").textContent = c.critical || 0;
    byId("sumHigh").textContent = c.high || 0;
    byId("sumMedium").textContent = c.medium || 0;
    byId("sumLow").textContent = c.low || 0;
    byId("sumAllowlisted").textContent = summary.allowlisted_count || 0;
    byId("scanMetaLine").textContent = `${modeLabel} • ${summary.total_findings || 0} active finding(s)`;

    const list = byId("findingsList");
    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (!findings.length) {
      list.innerHTML = `<div class="rounded-xl border border-[#A78BFA]/35 bg-[#A78BFA]/10 p-5 text-center text-sm text-[#A78BFA]">No active secrets or personal data matches found.</div>`;
    } else {
      list.innerHTML = findings.map((f) => (
        `<div class="rounded-xl border border-[#2A255A] bg-[#0B0A1C] p-3.5 text-xs">` +
        `<div class="flex justify-between font-mono"><span class="font-bold text-white">${esc(f.title)}</span><span class="uppercase text-[#FBBF24]">${esc(f.severity)} &bull; L${esc(f.line)}</span></div>` +
        `<div class="mt-1.5 rounded bg-[#12102B] p-2 font-mono text-slate-200">${esc(f.preview)}</div>` +
        `<div class="mt-1.5 text-slate-400">Fix: ${esc(f.fix)}</div></div>`
      )).join("");
    }

    const excluded = Array.isArray(data.allowlisted_findings) ? data.allowlisted_findings : [];
    const box = byId("allowlistedMatchesBox");
    if (excluded.length) {
      box.classList.remove("hidden");
      byId("allowlistedMatchesCount").textContent = String(excluded.length);
      byId("allowlistedMatchesList").innerHTML = excluded.map((f) => (
        `<div class="rounded bg-[#12102B] px-2.5 py-1 font-mono text-[11px]">${esc(f.title)} (L${esc(f.line)}): ${esc(f.preview)}</div>`
      )).join("");
    } else {
      box.classList.add("hidden");
    }

    byId("downloadJsonReportBtn").disabled = false;
    byId("downloadMdReportBtn").disabled = false;
  }

  function updatePricingUi() {
    const yearly = billingCycle === "yearly";
    byId("billingMonthlyBtn").className = yearly
      ? "rounded-lg px-3.5 py-2 text-xs font-semibold text-slate-300"
      : "rounded-lg bg-[#8B5CF6] px-3.5 py-2 text-xs font-semibold text-[#0B0A1C]";
    byId("billingYearlyBtn").className = yearly
      ? "rounded-lg bg-[#8B5CF6] px-3.5 py-2 text-xs font-semibold text-[#0B0A1C]"
      : "rounded-lg px-3.5 py-2 text-xs font-semibold text-slate-300";
    byId("proPriceDisplay").textContent = yearly ? "$190" : "$19";
    byId("proPeriodDisplay").textContent = yearly ? "/ 365 days" : "/ 30 days";
    byId("proBillingNote").textContent = yearly ? "One-time payment • 5,000 checks (2 months free)" : "One-time payment • 500 checks";
    byId("proQuotaFeatureText").textContent = yearly ? "5,000 checks / 365 days" : "500 checks / 30 days";
    byId("teamPriceDisplay").textContent = yearly ? "$790" : "$79";
    byId("teamPeriodDisplay").textContent = yearly ? "/ 365 days" : "/ 30 days";
    byId("teamBillingNote").textContent = yearly ? "One-time payment • 30,000 checks (2 months free)" : "One-time payment • 3,000 checks";
    byId("teamQuotaFeatureText").textContent = yearly ? "30,000 checks / 365 days" : "3,000 checks / 30 days";
  }

  async function verifyOrderOnServer(orderId, plan, cycle) {
    if (!isValidOrderId(orderId)) throw new Error("Invalid PayPal Order ID format.");
    const p = (plan || "pro").toLowerCase();
    const c = (cycle || "monthly").toLowerCase();
    const expectedAmount = (CONFIG.PRICES[p] && CONFIG.PRICES[p][c]) || 19;
    const res = await apiFetch("/billing/verify-order", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        order_id: orderId,
        plan: p,
        cycle: c,
        expected_amount: expectedAmount,
        currency: "USD",
        method: "PayPal",
        client_id: getClientId()
      })
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || "Order verification failed.");
    setSession({
      access_token: body.access_token,
      plan: body.plan,
      cycle: body.cycle,
      expires_at: body.expires_at,
      order_id: body.order_id
    });
    serverQuota = {
      plan: body.plan,
      limit: body.limit,
      used: body.used,
      remaining: body.remaining,
      requires_upgrade: false
    };
    refreshQuotaUi();
    return body;
  }

  document.querySelectorAll(".page-nav-trigger").forEach((el) => {
    el.addEventListener("click", (e) => {
      const page = el.getAttribute("data-page");
      if (page) {
        e.preventDefault();
        showPage(page);
      }
    });
  });

  byId("mobileMenuToggleBtn")?.addEventListener("click", () => byId("mobileNavDrawer")?.classList.toggle("hidden"));
  byId("langSel")?.addEventListener("change", (e) => applyLanguage(e.target.value));
  byId("billingMonthlyBtn")?.addEventListener("click", () => { billingCycle = "monthly"; updatePricingUi(); });
  byId("billingYearlyBtn")?.addEventListener("click", () => { billingCycle = "yearly"; updatePricingUi(); });

  document.querySelectorAll(".preset-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const key = b.getAttribute("data-preset");
      if (PRESETS[key]) {
        byId("scanInput").value = PRESETS[key];
        byId("charCounter").textContent = `${byId("scanInput").value.length.toLocaleString()} / 200,000`;
      }
    });
  });

  byId("scanInput")?.addEventListener("input", (e) => {
    byId("charCounter").textContent = `${e.target.value.length.toLocaleString()} / 200,000`;
  });

  byId("clearScanBtn")?.addEventListener("click", () => {
    byId("scanInput").value = "";
    byId("charCounter").textContent = "0 / 200,000";
  });

  byId("selectFileBtn")?.addEventListener("click", () => byId("scanFileInput")?.click());

  byId("scanFileInput")?.addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    if (file.size > CONFIG.MAX_FILE_BYTES) {
      showToast("File exceeds 5 MB limit.", true);
      return;
    }
    byId("uploadedFileMeta").textContent = `Selected: ${file.name} (${Math.ceil(file.size / 1024)} KB)`;
    const isMedia = /\.(pdf|png|jpe?g|webp)$/i.test(file.name);
    const sess = getSession();
    const notice = byId("scanNoticeBox");
    notice.classList.remove("hidden");

    if (isMedia) {
      if (!sess || !sess.access_token) {
        notice.className = "mt-3.5 rounded-xl border border-[#FBBF24]/40 bg-[#FBBF24]/10 p-3 text-xs text-[#FBBF24]";
        notice.textContent = "PDF and Image OCR require a server-verified Pro, Team, or Custom token.";
        showPage("pricing");
        return;
      }
      notice.className = "mt-3.5 rounded-xl border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 p-3 text-xs text-slate-100";
      notice.textContent = "Scanning PDF / Image via /scan/file...";
      const fd = new FormData();
      fd.append("file", file);
      fd.append("include_pii", String(!!byId("optIncludePii").checked));
      fd.append("redact_preview", String(!!byId("optRedactPreview").checked));
      fd.append("allowlist_json", JSON.stringify(memoryAllowlist));
      try {
        const res = await apiFetch("/scan/file", {
          method: "POST",
          headers: { Authorization: `Bearer ${sess.access_token}` },
          body: fd
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error((body.detail && body.detail.message) || body.detail || "File scan failed.");
        if (body.quota) serverQuota = body.quota;
        refreshQuotaUi();
        notice.textContent = `Completed ${body.source_type || "file"} scan via Hushscope API.`;
        renderReport(body, "API /scan/file");
      } catch (err) {
        notice.className = "mt-3.5 rounded-xl border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200";
        notice.textContent = err.message || "PDF/OCR scan failed.";
      }
      return;
    }

    try {
      byId("scanInput").value = (await file.text()).slice(0, 200000);
      byId("charCounter").textContent = `${byId("scanInput").value.length.toLocaleString()} / 200,000`;
    } catch {}
  });

  byId("applyAllowlistBtn")?.addEventListener("click", () => {
    memoryAllowlist = (byId("allowlistInput").value || "").split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    byId("allowlistCountBadge").textContent = `${memoryAllowlist.length} excluded`;
  });

  byId("clearAllowlistBtn")?.addEventListener("click", () => {
    byId("allowlistInput").value = "";
    memoryAllowlist = [];
    byId("allowlistCountBadge").textContent = "0 excluded";
  });

  byId("scanActionBtn")?.addEventListener("click", async () => {
    const content = (byId("scanInput").value || "").trim();
    if (!content) {
      showToast("Paste text or upload a file first.", true);
      return;
    }
    const sess = getSession();
    const headers = { "Content-Type": "application/json", "X-Hushscope-Client-Id": getClientId() };
    if (sess && sess.access_token) headers["Authorization"] = `Bearer ${sess.access_token}`;

    const notice = byId("scanNoticeBox");
    const scanBtn = byId("scanActionBtn");
    notice.classList.remove("hidden");
    notice.className = "mt-3.5 rounded-xl border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 p-3 text-xs text-slate-100";
    notice.textContent = "Running zero-retention scan on Hushscope API...";
    byId("scanSpinner")?.classList.remove("hidden");
    if (scanBtn) scanBtn.disabled = true;

    try {
      const res = await apiFetch("/scan", {
        method: "POST",
        headers,
        body: JSON.stringify({
          content,
          include_pii: !!byId("optIncludePii").checked,
          redact_preview: !!byId("optRedactPreview").checked,
          allowlist: memoryAllowlist,
          client_id: getClientId(),
          source_type: "text"
        })
      });
      const body = await res.json().catch(() => ({}));
      if (res.status === 429) {
        if (body && typeof body.detail === "object" && body.detail !== null) {
          serverQuota = Object.assign({}, serverQuota, body.detail);
        }
        refreshQuotaUi();
        notice.className = "mt-3.5 rounded-xl border border-[#FBBF24]/40 bg-[#FBBF24]/10 p-3 text-xs text-[#FBBF24]";
        notice.textContent = (body.detail && body.detail.message) || "Quota reached. Upgrade to continue.";
        showPage("pricing");
        return;
      }
      if (!res.ok) throw new Error((body.detail && body.detail.message) || body.detail || `Scan failed (${res.status}).`);
      if (body.quota) serverQuota = body.quota;
      setApiStatus("ok");
      refreshQuotaUi();
      notice.textContent = "Completed via Hushscope API (zero-retention).";
      renderReport(body, "API /scan");
    } catch (err) {
      setApiStatus("standby");
      notice.className = "mt-3.5 rounded-xl border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200";
      notice.textContent = (err && err.message) || "Unable to reach Hushscope API.";
    } finally {
      byId("scanSpinner")?.classList.add("hidden");
      if (scanBtn) scanBtn.disabled = false;
    }
  });

  byId("copyTokenBtn")?.addEventListener("click", () => {
    const sess = getSession();
    if (sess && sess.access_token) {
      navigator.clipboard?.writeText(sess.access_token);
      showToast("Session token copied.");
    }
  });

  byId("verifySessionBtn")?.addEventListener("click", async () => {
    const sess = getSession();
    if (!sess || !sess.access_token) return;
    const res = await apiFetch("/auth/verify", {
      method: "GET",
      headers: { Authorization: `Bearer ${sess.access_token}` }
    });
    showToast(res.ok ? "Session token is valid on server." : "Session token expired or invalid.", !res.ok);
  });

  byId("cancelSubBtn")?.addEventListener("click", () => {
    setSession(null);
    syncQuotaFromServer();
  });

  byId("restoreBtn")?.addEventListener("click", async () => {
    const oid = (byId("restoreId").value || "").trim();
    if (!oid) {
      showToast("Enter your PayPal Order ID.", true);
      return;
    }
    const [plan, cycle] = (byId("restorePlan").value || "pro:monthly").split(":");
    try {
      await verifyOrderOnServer(oid, plan, cycle);
      showToast("Plan verified and restored.");
    } catch (err) {
      showToast(err.message || "Verification failed.", true);
    }
  });

  document.querySelectorAll(".plan-cta-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeModalPlan = {
        key: (btn.getAttribute("data-plan-key") || "pro").toLowerCase(),
        label: btn.getAttribute("data-plan-label") || "Pro"
      };
      const price = (CONFIG.PRICES[activeModalPlan.key] && CONFIG.PRICES[activeModalPlan.key][billingCycle]) || 19;
      byId("checkoutPlanSummary").textContent = `${activeModalPlan.label} — ${billingCycle === "yearly" ? "Yearly" : "Monthly"}`;
      byId("checkoutPriceSummary").textContent = `$${price.toFixed(2)} USD`;
      byId("checkoutModalError").classList.add("hidden");
      byId("hushCheckoutModal").classList.remove("hidden");
      byId("hushCheckoutModal").classList.add("flex");
    });
  });

  byId("closeCheckoutModalBtn")?.addEventListener("click", () => {
    byId("hushCheckoutModal").classList.add("hidden");
    byId("hushCheckoutModal").classList.remove("flex");
  });

  byId("modalVerifyOrderBtn")?.addEventListener("click", async () => {
    const oid = (byId("modalOrderIdInput").value || "").trim();
    const errBox = byId("checkoutModalError");
    errBox.classList.add("hidden");
    if (!oid) {
      errBox.textContent = "Enter a PayPal Order ID.";
      errBox.classList.remove("hidden");
      return;
    }
    try {
      await verifyOrderOnServer(oid, activeModalPlan.key, billingCycle);
      byId("hushCheckoutModal").classList.add("hidden");
      byId("hushCheckoutModal").classList.remove("flex");
      showPage("scanner");
    } catch (err) {
      errBox.textContent = err.message || "Order verification failed.";
      errBox.classList.remove("hidden");
    }
  });

  byId("verifyLicenseBtn")?.addEventListener("click", async () => {
    const email = (byId("licEmail").value || "").trim();
    const key = (byId("licKey").value || "").trim();
    const box = byId("licenseStatusBox");
    box.classList.remove("hidden");
    try {
      const res = await apiFetch("/license/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, license_key: key, product: "self-hosted" })
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.detail || "License not found.");
      box.className = "mt-3 rounded-lg border border-[#A78BFA]/40 bg-[#A78BFA]/10 p-2.5 text-xs text-[#A78BFA]";
      box.textContent = "Active commercial license verified.";
    } catch (err) {
      box.className = "mt-3 rounded-lg border border-rose-500/40 bg-rose-950/40 p-2.5 text-xs text-rose-200";
      box.textContent = err.message || "Verification failed.";
    }
  });

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  byId("downloadJsonReportBtn")?.addEventListener("click", () => {
    latestReport && downloadFile("hushscope-report.json", JSON.stringify(latestReport, null, 2), "application/json");
  });

  byId("downloadMdReportBtn")?.addEventListener("click", () => {
    if (!latestReport) return;
    const s = latestReport.summary || {};
    const lines = ["# Hushscope Review Memo", `Risk: ${s.risk_level || "none"}`, `Findings: ${s.total_findings || 0}`, ""];
    (latestReport.findings || []).forEach((f) => {
      lines.push(`- [${String(f.severity || "").toUpperCase()}] ${f.title} (line ${f.line}): ${f.preview} — ${f.fix}`);
    });
    downloadFile("hushscope-review-memo.md", lines.join("\n"), "text/markdown");
  });

  document.querySelectorAll(".copy-code-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const code = byId(btn.getAttribute("data-copy-code"))?.innerText || "";
      navigator.clipboard?.writeText(code);
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = "Copy"; }, 1200);
    });
  });

  async function syncBillingConfig() {
    try {
      const res = await apiFetch("/billing/config", { method: "GET" });
      if (!res.ok) return;
      const cfg = await res.json();
      if (cfg && cfg.plans) {
        ["pro", "team", "custom"].forEach((k) => {
          if (cfg.plans[k]) {
            CONFIG.PRICES[k] = {
              monthly: Number(cfg.plans[k].monthly_usd ?? CONFIG.PRICES[k].monthly),
              yearly: Number(cfg.plans[k].yearly_usd ?? CONFIG.PRICES[k].yearly),
              monthlyQuota: Number(cfg.plans[k].monthly_quota ?? CONFIG.PRICES[k].monthlyQuota),
              yearlyQuota: Number(cfg.plans[k].yearly_quota ?? CONFIG.PRICES[k].yearlyQuota)
            };
          }
        });
      }
      if (cfg && cfg.free_quota && typeof cfg.free_quota.limit === "number") CONFIG.FREE_SCAN_LIMIT = cfg.free_quota.limit;
      if (cfg && cfg.max_upload_bytes) CONFIG.MAX_FILE_BYTES = Number(cfg.max_upload_bytes);
      if (cfg && cfg.paypal_me_url && byId("directPaypalLink")) byId("directPaypalLink").href = cfg.paypal_me_url;
      updatePricingUi();
    } catch {}
  }

  const dropZone = byId("fileDropZone");
  if (dropZone) {
    ["dragenter", "dragover"].forEach((ev) => {
      dropZone.addEventListener(ev, (e) => {
        e.preventDefault();
        dropZone.classList.add("border-[#A78BFA]", "bg-[#191638]/70");
      });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dropZone.addEventListener(ev, (e) => {
        e.preventDefault();
        dropZone.classList.remove("border-[#A78BFA]", "bg-[#191638]/70");
      });
    });
    dropZone.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      const inp = byId("scanFileInput");
      if (f && inp) {
        const dt = new DataTransfer();
        dt.items.add(f);
        inp.files = dt.files;
        inp.dispatchEvent(new Event("change"));
      }
    });
  }

  const contactFormEl = byId("planContactForm");
  if (contactFormEl) {
    contactFormEl.addEventListener("submit", async (e) => {
      e.preventDefault();
      const st = byId("contactFormStatus");
      const btn = byId("submitContactRequestBtn");
      const payload = {
        name: (byId("reqName")?.value || "").trim(),
        email: (byId("reqEmail")?.value || "").trim(),
        company: (byId("reqCompany")?.value || "").trim(),
        plan: (byId("reqPlan")?.value || "Legal Firm / Enterprise Invoice").trim(),
        message: (byId("reqMessage")?.value || "").trim()
      };
      if (btn) btn.disabled = true;
      st.classList.remove("hidden");
      st.className = "mb-4 rounded-xl border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 p-3.5 text-xs text-slate-100";
      st.textContent = "Submitting request...";
      try {
        const res = await apiFetch("/contact", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.detail || "Unable to submit request.");
        st.className = "mb-4 rounded-xl border border-[#A78BFA]/40 bg-[#A78BFA]/10 p-3.5 text-xs text-[#A78BFA]";
        st.textContent = `Request logged (${body.reference_id}). For formal NDA/invoice attachments, email contact.hushscope@gmail.com.`;
        contactFormEl.reset();
      } catch (err) {
        st.className = "mb-4 rounded-xl border border-rose-500/40 bg-rose-950/40 p-3.5 text-xs text-rose-200";
        st.textContent = `${err.message || "Submission failed."} Fallback: contact.hushscope@gmail.com`;
      } finally {
        if (btn) btn.disabled = false;
      }
    }, true);
  }

  window.addEventListener("hashchange", () => {
    const h = (location.hash || "").replace(/^#/, "");
    if (PAGE_IDS.includes(h)) showPage(h, false);
  });

  const initialHash = (location.hash || "").replace(/^#/, "");
  showPage(PAGE_IDS.includes(initialHash) ? initialHash : "home", false);
  updatePricingUi();
  syncBillingConfig();
  syncQuotaFromServer();
})();
