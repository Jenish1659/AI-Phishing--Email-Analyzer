// AI Phishing Email Analyzer Frontend Logic

document.addEventListener("DOMContentLoaded", () => {
  // State
  let currentReport = null;
  let selectedFile = null;
  let sampleList = [];
  let currentFilter = "ALL";

  // Elements
  const tabBtnPaste = document.getElementById("tab-btn-paste");
  const tabBtnFile = document.getElementById("tab-btn-file");
  const tabPaste = document.getElementById("tab-paste");
  const tabFile = document.getElementById("tab-file");
  const emailTextInput = document.getElementById("email-text-input");
  const fileInput = document.getElementById("file-input");
  const dropzone = document.getElementById("dropzone");
  const browseFileBtn = document.getElementById("browse-file-btn");
  const fileSelectedBadge = document.getElementById("file-selected-badge");
  const fileNameLabel = document.getElementById("file-name-label");
  const removeFileBtn = document.getElementById("remove-file-btn");
  const sampleSelect = document.getElementById("sample-select");
  const analyzeBtn = document.getElementById("analyze-btn");
  const clearInputBtn = document.getElementById("clear-input-btn");
  const loadingSpinner = document.getElementById("loading-spinner");
  const emptyState = document.getElementById("empty-state");
  const resultsSection = document.getElementById("results-section");

  // Executive elements
  const scoreDial = document.getElementById("score-dial");
  const gaugeScoreVal = document.getElementById("gauge-score-val");
  const gaugeFillCircle = document.getElementById("gauge-fill-circle");
  const riskLevelBadge = document.getElementById("risk-level-badge");
  const reportIdLabel = document.getElementById("report-id-label");
  const reportTimeLabel = document.getElementById("report-time-label");
  const reportSubject = document.getElementById("report-subject");
  const metaFrom = document.getElementById("meta-from");
  const metaName = document.getElementById("meta-name");
  const metaDomain = document.getElementById("meta-domain");
  const metaReplyTo = document.getElementById("meta-reply-to");
  const categoryChipsRow = document.getElementById("category-chips-row");

  // AI elements
  const aiProviderPill = document.getElementById("ai-provider-pill");
  const aiSummaryText = document.getElementById("ai-summary-text");
  const aiNarrativeText = document.getElementById("ai-narrative-text");
  const aiKeyRisks = document.getElementById("ai-key-risks");
  const aiActions = document.getElementById("ai-actions");

  // Findings elements
  const findingsContainer = document.getElementById("findings-container");
  const findingsCounter = document.getElementById("findings-counter");
  const findingsFilter = document.getElementById("findings-filter");

  // URL table
  const urlTableBody = document.getElementById("url-table-body");

  // Headers & Attachments
  const headersCard = document.getElementById("headers-card");
  const authGrid = document.getElementById("auth-grid");
  const rawHeadersPre = document.getElementById("raw-headers-pre");
  const attachmentsCard = document.getElementById("attachments-card");
  const attachmentsGrid = document.getElementById("attachments-grid");

  // Quishing & Transit elements
  const quishingCard = document.getElementById("quishing-card");
  const quishingList = document.getElementById("quishing-list");
  const quishingBadge = document.getElementById("quishing-badge");
  const transitCard = document.getElementById("transit-card");
  const transitTimeline = document.getElementById("transit-timeline");
  const transitHopsCounter = document.getElementById("transit-hops-counter");

  // YARA & Threat Hunting Modal
  const openYaraModalBtn = document.getElementById("open-yara-modal-btn");
  const closeYaraBtn = document.getElementById("close-yara-btn");
  const yaraModal = document.getElementById("yara-modal");
  const tabYaraRuleBtn = document.getElementById("tab-yara-rule-btn");
  const tabIocsBtn = document.getElementById("tab-iocs-btn");
  const tabSiemBtn = document.getElementById("tab-siem-btn");
  const yaraTabContent = document.getElementById("yara-tab-content");
  const iocsTabContent = document.getElementById("iocs-tab-content");
  const siemTabContent = document.getElementById("siem-tab-content");
  const yaraRulePre = document.getElementById("yara-rule-pre");
  const iocsTextPre = document.getElementById("iocs-text-pre");
  const siemJsonPre = document.getElementById("siem-json-pre");
  const copyYaraBtn = document.getElementById("copy-yara-btn");
  const downloadYaraFileBtn = document.getElementById("download-yara-file-btn");

  // Action buttons
  const downloadJsonBtn = document.getElementById("download-json-btn");
  const printReportBtn = document.getElementById("print-report-btn");

  // Settings modal
  const openSettingsBtn = document.getElementById("open-settings-btn");
  const closeSettingsBtn = document.getElementById("close-settings-btn");
  const settingsModal = document.getElementById("settings-modal");
  const geminiApiKeyInput = document.getElementById("gemini-api-key-input");
  const geminiModelSelect = document.getElementById("gemini-model-select");
  const testApiKeyBtn = document.getElementById("test-api-key-btn");
  const saveSettingsBtn = document.getElementById("save-settings-btn");
  const apiTestStatus = document.getElementById("api-test-status");

  // History drawer
  const openHistoryBtn = document.getElementById("open-history-btn");
  const closeHistoryBtn = document.getElementById("close-history-btn");
  const historyDrawer = document.getElementById("history-drawer");
  const historyBackdrop = document.getElementById("history-backdrop");
  const historyList = document.getElementById("history-list");
  const historyCount = document.getElementById("history-count");
  const clearHistoryBtn = document.getElementById("clear-history-btn");

  // Init Settings from LocalStorage
  const savedApiKey = localStorage.getItem("phish_gemini_key") || "";
  const savedModel = localStorage.getItem("phish_gemini_model") || "gemini-1.5-flash";
  if (savedApiKey) geminiApiKeyInput.value = savedApiKey;
  if (savedModel) geminiModelSelect.value = savedModel;

  // Fetch initial samples & history count
  loadSamples();
  refreshHistory();

  // Tab switching
  tabBtnPaste.addEventListener("click", () => {
    tabBtnPaste.classList.add("active");
    tabBtnFile.classList.remove("active");
    tabPaste.classList.add("active");
    tabFile.classList.remove("active");
  });

  tabBtnFile.addEventListener("click", () => {
    tabBtnFile.classList.add("active");
    tabBtnPaste.classList.remove("active");
    tabFile.classList.add("active");
    tabPaste.classList.remove("active");
  });

  // Drag and drop
  browseFileBtn.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("click", (e) => {
    if (e.target !== removeFileBtn) fileInput.click();
  });

  ["dragenter", "dragover"].forEach(eventName => {
    dropzone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach(eventName => {
    dropzone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileSelected(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener("change", (e) => {
    if (e.target.files && e.target.files.length > 0) {
      handleFileSelected(e.target.files[0]);
    }
  });

  function handleFileSelected(file) {
    selectedFile = file;
    fileNameLabel.textContent = file.name;
    fileSelectedBadge.classList.remove("hidden");
  }

  removeFileBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    selectedFile = null;
    fileInput.value = "";
    fileSelectedBadge.classList.add("hidden");
  });

  // Clear button
  clearInputBtn.addEventListener("click", () => {
    emailTextInput.value = "";
    selectedFile = null;
    fileInput.value = "";
    fileSelectedBadge.classList.add("hidden");
    sampleSelect.value = "";
  });

  // Load Samples Dropdown
  async function loadSamples() {
    try {
      const resp = await fetch("/api/samples");
      if (resp.ok) {
        sampleList = await resp.json();
        sampleSelect.innerHTML = '<option value="">-- Choose a realistic scenario --</option>';
        sampleList.forEach((s, idx) => {
          const opt = document.createElement("option");
          opt.value = idx;
          opt.textContent = `${idx + 1}. ${s.title}`;
          sampleSelect.appendChild(opt);
        });
      }
    } catch (err) {
      console.error("Could not load test samples:", err);
    }
  }

  sampleSelect.addEventListener("change", (e) => {
    const idx = e.target.value;
    if (idx !== "") {
      const sample = sampleList[idx];
      if (sample) {
        // Switch to Paste tab and populate content
        tabBtnPaste.click();
        emailTextInput.value = sample.content;
      }
    }
  });

  // Analyze Action
  analyzeBtn.addEventListener("click", async () => {
    const isFileTab = tabFile.classList.contains("active");
    const apiKey = geminiApiKeyInput.value.trim();

    if (isFileTab && !selectedFile) {
      alert("Please choose or drop an .eml/.msg file first, or switch to the Paste tab.");
      return;
    }
    if (!isFileTab && !emailTextInput.value.trim()) {
      alert("Please paste email content or select a sample from the dropdown.");
      return;
    }

    setLoading(true);

    try {
      let response;
      if (isFileTab && selectedFile) {
        const formData = new FormData();
        formData.append("file", selectedFile);
        if (apiKey) formData.append("api_key", apiKey);

        response = await fetch("/api/analyze/file", {
          method: "POST",
          body: formData
        });
      } else {
        response = await fetch("/api/analyze/text", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            text: emailTextInput.value,
            api_key: apiKey || null
          })
        });
      }

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.detail || "Analysis request failed.");
      }

      const report = await response.json();
      currentReport = report;
      renderReport(report);
      refreshHistory();

    } catch (err) {
      alert(`Analysis Error: ${err.message}`);
    } finally {
      setLoading(false);
    }
  });

  function setLoading(loading) {
    if (loading) {
      loadingSpinner.classList.remove("hidden");
      analyzeBtn.disabled = true;
    } else {
      loadingSpinner.classList.add("hidden");
      analyzeBtn.disabled = false;
    }
  }

  // Render Report
  function renderReport(report) {
    emptyState.classList.add("hidden");
    resultsSection.classList.remove("hidden");
    resultsSection.scrollIntoView({ behavior: "smooth" });

    const risk = report.risk;
    const email = report.email;
    const ai = report.ai_assessment;

    // 1. Dial and Risk Level
    updateGauge(risk.score, risk.level);

    // 2. Email Details
    reportIdLabel.textContent = "#" + report.id.substring(0, 8);
    reportTimeLabel.textContent = new Date(report.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    reportSubject.textContent = email.subject || "(No Subject Detected)";
    metaFrom.textContent = email.sender_email || email.sender_raw || "Unknown";
    metaName.textContent = email.sender_name || "(None specified)";
    metaDomain.textContent = email.sender_domain || "(None)";
    metaReplyTo.textContent = email.reply_to_email || "(Matches From or None)";

    // Category Score Chips
    categoryChipsRow.innerHTML = "";
    for (const [cat, pts] of Object.entries(risk.breakdown || {})) {
      if (pts > 0) {
        const chip = document.createElement("span");
        chip.className = "cat-chip has-points";
        chip.textContent = `${cat}: +${pts} pts`;
        categoryChipsRow.appendChild(chip);
      }
    }

    // 3. AI Threat Assessment
    aiProviderPill.textContent = ai.provider || "Security Reasoning Engine";
    aiSummaryText.textContent = ai.summary;
    aiNarrativeText.textContent = ai.threat_narrative;

    aiKeyRisks.innerHTML = "";
    (ai.key_risks || []).forEach(r => {
      const li = document.createElement("li");
      li.textContent = r;
      aiKeyRisks.appendChild(li);
    });

    aiActions.innerHTML = "";
    (ai.recommended_actions || []).forEach(a => {
      const li = document.createElement("li");
      li.textContent = a;
      aiActions.appendChild(li);
    });

    // 4. Detected Findings
    findingsCounter.textContent = `${report.findings.length} indicators`;
    renderFindings(report.findings);

    // 5. Safe URL Inspector Table
    renderURLTable(email.urls || []);

    // 6. Headers & Auth
    renderHeaders(email.headers || {});

    // 7. Quishing (QR Codes)
    renderQuishing(email.qr_codes || []);

    // 8. Email Transit Route / Hop Visualizer
    renderTransit(email.transit);

    // 9. Attachments
    renderAttachments(email.attachments || []);
  }

  // Radial Gauge Animation
  function updateGauge(score, level) {
    gaugeScoreVal.textContent = score;
    riskLevelBadge.textContent = `${level} RISK`;
    riskLevelBadge.className = `risk-level-badge risk-${level}`;

    // SVG stroke calculation (radius=50 => circumference = 2 * PI * 50 = 314.159)
    const circumference = 314.159;
    const offset = circumference - (score / 100) * circumference;
    gaugeFillCircle.style.strokeDashoffset = offset;

    // Set color based on risk level
    const colors = {
      CRITICAL: "#ff4d4d",
      HIGH: "#fa8936",
      MEDIUM: "#ecc94b",
      LOW: "#38a169"
    };
    gaugeFillCircle.style.stroke = colors[level] || "#38a169";
  }

  // Render Findings List
  function renderFindings(findings) {
    findingsContainer.innerHTML = "";

    const filtered = currentFilter === "ALL"
      ? findings
      : findings.filter(f => f.severity === currentFilter);

    if (filtered.length === 0) {
      findingsContainer.innerHTML = `
        <div style="text-align: center; color: var(--text-dim); padding: 1.5rem;">
          No indicators matching filter "${currentFilter}".
        </div>
      `;
      return;
    }

    filtered.forEach(f => {
      const item = document.createElement("div");
      item.className = `finding-item sev-${f.severity}`;

      item.innerHTML = `
        <div class="finding-header-row">
          <div class="finding-title-box">
            <span class="badge-sev ${f.severity}">${f.severity}</span>
            <span class="badge-cat">${f.category}</span>
            <h4 class="finding-title">${escapeHtml(f.title)}</h4>
          </div>
          <span class="finding-points">+${f.points} pts</span>
        </div>

        <p class="finding-desc">${escapeHtml(f.description)}</p>

        ${f.evidence ? `<div class="finding-evidence"><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</div>` : ""}

        <div class="finding-explainer-grid">
          <div class="explainer-box why">
            <div class="explainer-label">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <circle cx="12" cy="12" r="10"/>
                <line x1="12" y1="16" x2="12" y2="12"/>
                <line x1="12" y1="8" x2="12.01" y2="8"/>
              </svg>
              Why is this suspicious?
            </div>
            <p class="explainer-text">${escapeHtml(f.why)}</p>
          </div>

          <div class="explainer-box action">
            <div class="explainer-label">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              </svg>
              What should I do?
            </div>
            <p class="explainer-text">${escapeHtml(f.what_to_do)}</p>
          </div>
        </div>
      `;
      findingsContainer.appendChild(item);
    });
  }

  // Findings Filter Handlers
  findingsFilter.querySelectorAll(".filter-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      findingsFilter.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      currentFilter = btn.getAttribute("data-filter");
      if (currentReport) renderFindings(currentReport.findings);
    });
  });

  // Render URL Inspector Table
  function renderURLTable(urls) {
    urlTableBody.innerHTML = "";
    if (urls.length === 0) {
      urlTableBody.innerHTML = `
        <tr>
          <td colspan="7" style="text-align: center; color: var(--text-dim); padding: 1.5rem;">
            No external hyperlinks detected in email body.
          </td>
        </tr>
      `;
      return;
    }

    urls.forEach(u => {
      const tr = document.createElement("tr");

      const flagsHtml = (u.flags || []).map(fl => `<span class="anomaly-tag">${escapeHtml(fl)}</span>`).join("") || '<span style="color: var(--text-dim);">Clean</span>';

      tr.innerHTML = `
        <td class="defanged-cell">${escapeHtml(u.defanged_url)}</td>
        <td class="anchor-cell">${u.anchor_text ? escapeHtml(u.anchor_text) : '<span style="color: var(--text-dim);">(none)</span>'}</td>
        <td class="host-cell">${escapeHtml(u.domain || "-")}</td>
        <td>${u.is_https ? '<span style="color: #4ade80;">Yes</span>' : '<span style="color: #f87171;">HTTP</span>'}</td>
        <td>${flagsHtml}</td>
        <td><span class="badge-url-risk risk-${u.risk_level}">${u.risk_level}</span></td>
        <td>
          <button class="copy-btn" data-url="${escapeHtml(u.defanged_url)}">Copy IOC</button>
        </td>
      `;
      urlTableBody.appendChild(tr);
    });

    // Attach copy IOC buttons
    urlTableBody.querySelectorAll(".copy-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        const val = btn.getAttribute("data-url");
        navigator.clipboard.writeText(val);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => btn.textContent = orig, 1500);
      });
    });
  }

  // Render Headers
  function renderHeaders(headers) {
    authGrid.innerHTML = "";
    const authResults = headers["Authentication-Results"] || headers["ARC-Authentication-Results"] || "";

    const checkAuth = (mechanism) => {
      const lower = authResults.lower ? authResults.lower() : String(authResults).toLowerCase();
      if (lower.includes(`${mechanism}=pass`)) return { status: "PASS", cls: "auth-pass" };
      if (lower.includes(`${mechanism}=fail`) || lower.includes(`${mechanism}=softfail`)) return { status: "FAIL", cls: "auth-fail" };
      return { status: "NOT CONFIGURED / NONE", cls: "auth-none" };
    };

    const mechanisms = [
      { name: "SPF Verification", ...checkAuth("spf") },
      { name: "DKIM Signature", ...checkAuth("dkim") },
      { name: "DMARC Alignment", ...checkAuth("dmarc") }
    ];

    mechanisms.forEach(m => {
      const card = document.createElement("div");
      card.className = "auth-card";
      card.innerHTML = `
        <div class="auth-header">${m.name}</div>
        <div class="auth-status ${m.cls}">${m.status}</div>
      `;
      authGrid.appendChild(card);
    });

    rawHeadersPre.textContent = Object.keys(headers).length > 0
      ? JSON.stringify(headers, null, 2)
      : "No raw MIME headers extracted (plain-text input).";
  }

  // Render Quishing (QR Codes)
  function renderQuishing(qrCodes) {
    if (!qrCodes || qrCodes.length === 0) {
      quishingCard.classList.add("hidden");
      return;
    }
    quishingCard.classList.remove("hidden");
    quishingList.innerHTML = "";

    qrCodes.forEach(qr => {
      const item = document.createElement("div");
      item.className = "quish-item";
      const thumbHtml = qr.image_preview_base64
        ? `<div class="quish-thumb"><img src="data:image/png;base64,${qr.image_preview_base64}" alt="QR Thumbnail" /></div>`
        : `<div class="quish-thumb" style="color: #64748b; font-size: 2.2rem; min-width: 90px; text-align: center;">📷</div>`;

      const flagsHtml = (qr.url_analysis && qr.url_analysis.flags && qr.url_analysis.flags.length > 0)
        ? qr.url_analysis.flags.map(fl => `<span class="anomaly-tag">${escapeHtml(fl)}</span>`).join("")
        : '<span class="anomaly-tag">Scanned QR Code Target</span>';

      item.innerHTML = `
        ${thumbHtml}
        <div class="quish-details">
          <div class="quish-source-label">Detected in: <strong>${escapeHtml(qr.source)}</strong></div>
          <div class="quish-url-box">
            <strong>Decoded Target:</strong> <code>${escapeHtml(qr.defanged_text)}</code>
          </div>
          <div class="quish-flags">${flagsHtml}</div>
        </div>
      `;
      quishingList.appendChild(item);
    });
  }

  // Render Transit Route / Hop Visualizer
  function renderTransit(transit) {
    if (!transit || !transit.hops || transit.hops.length === 0) {
      transitCard.classList.add("hidden");
      return;
    }
    transitCard.classList.remove("hidden");
    transitHopsCounter.textContent = `${transit.total_hops} Server Hops (${transit.total_transit_seconds}s total transit)`;
    transitTimeline.innerHTML = "";

    transit.hops.forEach((hop, idx) => {
      const isOrigin = (idx === 0);
      const isEdge = (idx === transit.hops.length - 1);
      const hopItem = document.createElement("div");
      hopItem.className = `transit-hop-item ${isOrigin ? "origin" : ""} ${isEdge ? "edge" : ""}`;

      const tlsBadge = hop.is_tls
        ? `<span class="hop-tls-badge tls">🔒 TLS Encrypted (${escapeHtml(hop.protocol)})</span>`
        : `<span class="hop-tls-badge no-tls">⚠️ Plaintext / Unencrypted (${escapeHtml(hop.protocol)})</span>`;

      const ipTypeTag = hop.is_private_ip ? "RFC 1918 Private LAN" : "Public WAN";

      const flagsHtml = (hop.flags || []).map(fl => `<span class="anomaly-tag">${escapeHtml(fl)}</span>`).join("");

      hopItem.innerHTML = `
        <div class="hop-number-badge">${hop.hop_number}</div>
        <div class="hop-main">
          <div class="hop-route-header">
            <span class="hop-title">${isOrigin ? "Originating Mail Server / Client: " : (isEdge ? "Edge Receiving Gateway: " : "Intermediate Relay MTA: ")}${escapeHtml(hop.from_host || hop.from_ip || "Internal Host")}</span>
            ${tlsBadge}
          </div>
          <div class="hop-meta">
            ${hop.from_ip ? `<span class="ip-chip">${escapeHtml(hop.from_ip)} (${ipTypeTag})</span>` : ""}
            ${hop.by_host ? `<span>by MTA: <strong>${escapeHtml(hop.by_host)}</strong></span>` : ""}
            ${hop.delay_seconds > 0 ? `<span class="delay-chip">+${hop.delay_seconds}s delay</span>` : ""}
            <span>${escapeHtml(hop.timestamp_raw || "")}</span>
          </div>
          ${flagsHtml ? `<div class="hop-flags">${flagsHtml}</div>` : ""}
        </div>
      `;
      transitTimeline.appendChild(hopItem);
    });
  }

  // Render Attachments
  function renderAttachments(attachments) {
    if (!attachments || attachments.length === 0) {
      attachmentsCard.classList.add("hidden");
      return;
    }
    attachmentsCard.classList.remove("hidden");
    attachmentsGrid.innerHTML = "";

    attachments.forEach(att => {
      const card = document.createElement("div");
      card.className = `attachment-card ${att.is_dangerous ? "dangerous" : ""}`;
      card.innerHTML = `
        <div style="width: 100%;">
          <div class="att-name">${escapeHtml(att.filename)}</div>
          <div class="att-meta">Size: ${(att.size / 1024).toFixed(1)} KB | Ext: ${att.extension || "none"}</div>
          ${att.sha256 ? `<div class="hash-box"><strong>SHA-256:</strong> ${escapeHtml(att.sha256)}</div>` : ""}
          ${att.md5 ? `<div class="hash-box"><strong>MD5:</strong> ${escapeHtml(att.md5)}</div>` : ""}
          ${att.is_dangerous ? `<div style="color: var(--color-critical); font-size: 0.75rem; margin-top: 0.35rem;">⚠️ ${escapeHtml(att.reason)}</div>` : ""}
        </div>
      `;
      attachmentsGrid.appendChild(card);
    });
  }

  // YARA & Threat Hunting Modal Handlers
  let currentIocData = null;

  openYaraModalBtn.addEventListener("click", async () => {
    if (!currentReport) return;
    yaraModal.classList.remove("hidden");
    yaraRulePre.textContent = currentReport.yara_rule || "Generating YARA signature...";

    // Load tab 1 as active
    tabYaraRuleBtn.click();

    try {
      const resp = await fetch(`/api/analysis/${currentReport.id}/iocs`);
      if (resp.ok) {
        currentIocData = await resp.json();
        iocsTextPre.textContent = currentIocData.defanged_text || "No IOCs extracted.";
        siemJsonPre.textContent = JSON.stringify(currentIocData, null, 2);
      }
    } catch (e) {
      console.error("Failed to load IOC package:", e);
    }
  });

  closeYaraBtn.addEventListener("click", () => {
    yaraModal.classList.add("hidden");
  });

  // Modal tabs
  tabYaraRuleBtn.addEventListener("click", () => {
    tabYaraRuleBtn.classList.add("active");
    tabIocsBtn.classList.remove("active");
    tabSiemBtn.classList.remove("active");
    yaraTabContent.classList.remove("hidden");
    iocsTabContent.classList.add("hidden");
    siemTabContent.classList.add("hidden");
  });

  tabIocsBtn.addEventListener("click", () => {
    tabIocsBtn.classList.add("active");
    tabYaraRuleBtn.classList.remove("active");
    tabSiemBtn.classList.remove("active");
    iocsTabContent.classList.remove("hidden");
    yaraTabContent.classList.add("hidden");
    siemTabContent.classList.add("hidden");
  });

  tabSiemBtn.addEventListener("click", () => {
    tabSiemBtn.classList.add("active");
    tabYaraRuleBtn.classList.remove("active");
    tabIocsBtn.classList.remove("active");
    siemTabContent.classList.remove("hidden");
    yaraTabContent.classList.add("hidden");
    iocsTabContent.classList.add("hidden");
  });

  copyYaraBtn.addEventListener("click", () => {
    let textToCopy = "";
    if (!yaraTabContent.classList.contains("hidden")) {
      textToCopy = yaraRulePre.textContent;
    } else if (!iocsTabContent.classList.contains("hidden")) {
      textToCopy = iocsTextPre.textContent;
    } else {
      textToCopy = siemJsonPre.textContent;
    }

    navigator.clipboard.writeText(textToCopy);
    const orig = copyYaraBtn.textContent;
    copyYaraBtn.textContent = "Copied to Clipboard!";
    setTimeout(() => copyYaraBtn.textContent = orig, 1500);
  });

  downloadYaraFileBtn.addEventListener("click", () => {
    if (!currentReport) return;
    const ruleContent = currentReport.yara_rule || yaraRulePre.textContent;
    const blob = new Blob([ruleContent], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishing_campaign_${currentReport.id.substring(0, 8)}.yar`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // Export JSON Report
  downloadJsonBtn.addEventListener("click", () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishing_analysis_${currentReport.id.substring(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // Print Report
  printReportBtn.addEventListener("click", () => {
    window.print();
  });

  // Settings Modal Handlers
  openSettingsBtn.addEventListener("click", () => {
    apiTestStatus.classList.add("hidden");
    settingsModal.classList.remove("hidden");
  });

  closeSettingsBtn.addEventListener("click", () => {
    settingsModal.classList.add("hidden");
  });

  saveSettingsBtn.addEventListener("click", () => {
    const key = geminiApiKeyInput.value.trim();
    const model = geminiModelSelect.value;
    localStorage.setItem("phish_gemini_key", key);
    localStorage.setItem("phish_gemini_model", model);
    settingsModal.classList.add("hidden");
  });

  testApiKeyBtn.addEventListener("click", async () => {
    const key = geminiApiKeyInput.value.trim();
    if (!key) {
      showApiStatus("Please enter an API key first.", false);
      return;
    }
    testApiKeyBtn.disabled = true;
    testApiKeyBtn.textContent = "Testing...";
    try {
      const resp = await fetch("/api/settings/verify-key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ api_key: key })
      });
      const data = await resp.json();
      showApiStatus(data.message, data.valid);
    } catch (e) {
      showApiStatus(`Validation failed: ${e.message}`, false);
    } finally {
      testApiKeyBtn.disabled = false;
      testApiKeyBtn.textContent = "Test Key";
    }
  });

  function showApiStatus(msg, success) {
    apiTestStatus.textContent = msg;
    apiTestStatus.className = `status-msg ${success ? "success" : "error"}`;
    apiTestStatus.classList.remove("hidden");
  }

  // History Drawer Handlers
  openHistoryBtn.addEventListener("click", () => {
    historyDrawer.classList.add("open");
    historyBackdrop.classList.remove("hidden");
    refreshHistory();
  });

  closeHistoryBtn.addEventListener("click", closeHistory);
  historyBackdrop.addEventListener("click", closeHistory);

  function closeHistory() {
    historyDrawer.classList.remove("open");
    historyBackdrop.classList.add("hidden");
  }

  async function refreshHistory() {
    try {
      const resp = await fetch("/api/history");
      if (resp.ok) {
        const list = await resp.json();
        historyCount.textContent = list.length;
        renderHistoryList(list);
      }
    } catch (err) {
      console.error("Failed to load history:", err);
    }
  }

  function renderHistoryList(list) {
    if (list.length === 0) {
      historyList.innerHTML = '<div class="empty-history">No previous scans recorded.</div>';
      return;
    }

    historyList.innerHTML = "";
    list.forEach(item => {
      const card = document.createElement("div");
      card.className = "history-card";
      card.innerHTML = `
        <div class="history-top">
          <span class="history-badge risk-${item.risk_level}">${item.risk_level} (${item.risk_score})</span>
          <span class="history-time">${new Date(item.created_at).toLocaleDateString()}</span>
        </div>
        <div class="history-subj">${escapeHtml(item.subject || "(No Subject)")}</div>
        <div class="history-sender">${escapeHtml(item.sender || "Unknown")}</div>
      `;
      card.addEventListener("click", async () => {
        closeHistory();
        setLoading(true);
        try {
          const detailResp = await fetch(`/api/history/${item.id}`);
          if (detailResp.ok) {
            const report = await detailResp.json();
            currentReport = report;
            renderReport(report);
          }
        } catch (e) {
          alert(`Error loading scan: ${e.message}`);
        } finally {
          setLoading(false);
        }
      });
      historyList.appendChild(card);
    });
  }

  clearHistoryBtn.addEventListener("click", async () => {
    if (confirm("Clear all scan history?")) {
      try {
        await fetch("/api/history", { method: "DELETE" });
        refreshHistory();
      } catch (err) {
        alert("Failed to clear history.");
      }
    }
  });

  function escapeHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }
});
