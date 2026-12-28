(function () {
  "use strict";

  const MAX_CHARS = 10000;

  const SAMPLES = {
    kyc: {
      text: "Your SBI account will be blocked today. Update KYC: http://sbi-kyc-update.example/login",
      channel: "sms",
      sender: "+919876543210",
      subject: ""
    },
    upi: {
      text: "To receive ₹2,000 cashback, scan this QR and enter your UPI PIN.",
      channel: "whatsapp",
      sender: "",
      subject: ""
    },
    job: {
      text: "Work from home: earn ₹5,000 daily by liking videos. Message us on Telegram.",
      channel: "whatsapp",
      sender: "",
      subject: ""
    },
    otp: {
      text: "482913 is your OTP for login. Do not share it with anyone.",
      channel: "sms",
      sender: "AD-BANKIN-S",
      subject: ""
    },
    delivery: {
      text: "Your order is out for delivery today. Track it in the app.",
      channel: "sms",
      sender: "AD-SHOPIN-S",
      subject: ""
    }
  };

  const VERDICT_META = {
    Scam: {
      cls: "verdict-scam",
      headline: "This looks like a scam",
      supporting: "Don't click, reply, call or pay.",
      button: "Report this",
      svg: '<svg width="32" height="32" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M15.73 3H8.27L3 8.27v7.46L8.27 21h7.46L21 15.73V8.27L15.73 3zM17 15.74L15.74 17 12 13.26 8.26 17 7 15.74 10.74 12 7 8.26 8.26 7 12 10.74 15.74 7 17 8.26 13.26 12 17 15.74z"/></svg>'
    },
    Suspicious: {
      cls: "verdict-suspicious",
      headline: "Be careful with this",
      supporting: "Check with the sender through an app or number you trust.",
      button: "How to verify",
      svg: '<svg width="32" height="32" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z"/></svg>'
    },
    Safe: {
      cls: "verdict-safe",
      headline: "No scam signs found",
      supporting: "This doesn't prove who sent it.",
      button: "Check another",
      svg: '<svg width="32" height="32" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></svg>'
    },
    Inconclusive: {
      cls: "verdict-inconclusive",
      headline: "Not enough to judge",
      supporting: "Don't act yet. Add the sender or full message.",
      button: "Add details",
      svg: '<svg width="32" height="32" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 17h-2v-2h2v2zm2.07-7.75l-.9.92C13.45 12.9 13 13.5 13 15h-2v-.5c0-1.1.45-2.1 1.17-2.83l1.24-1.26c.37-.36.59-.86.59-1.41 0-1.1-.9-2-2-2s-2 .9-2 2H8c0-2.21 1.79-4 4-4s4 1.79 4 4c0 .88-.36 1.68-.93 2.25z"/></svg>'
    }
  };

  const form = document.getElementById("analyze-form");
  const messageInput = document.getElementById("message-input");
  const channelSelect = document.getElementById("channel-select");
  const senderInput = document.getElementById("sender-input");
  const subjectInput = document.getElementById("subject-input");
  const charCount = document.getElementById("char-count");
  const charError = document.getElementById("char-error");
  const btnCheck = document.getElementById("btn-check");
  const btnClear = document.getElementById("btn-clear");

  const stateEmpty = document.getElementById("state-empty");
  const stateChecking = document.getElementById("state-checking");
  const stateError = document.getElementById("state-error");
  const errorMessage = document.getElementById("error-message");
  const stateResult = document.getElementById("state-result");

  const verdictBanner = document.getElementById("verdict-banner");
  const verdictIcon = document.getElementById("verdict-icon");
  const verdictWord = document.getElementById("verdict-word");
  const verdictHeadline = document.getElementById("verdict-headline");
  const verdictSupporting = document.getElementById("verdict-supporting");
  const basicChecksBanner = document.getElementById("basic-checks-banner");
  const actionsList = document.getElementById("actions-list");
  const btnMainAction = document.getElementById("btn-main-action");
  const riskScoreValue = document.getElementById("risk-score-value");
  const meterFill = document.getElementById("meter-fill");
  const categoryValue = document.getElementById("category-value");
  const confidenceValue = document.getElementById("confidence-value");
  const highlightedMessage = document.getElementById("highlighted-message");
  const reasonsList = document.getElementById("reasons-list");
  const noReasonsNote = document.getElementById("no-reasons-note");
  const assumptionsList = document.getElementById("assumptions-list");

  const dialogEmergency = document.getElementById("dialog-emergency");
  const dialogPrivacy = document.getElementById("dialog-privacy");

  function showPanelState(name) {
    stateEmpty.hidden = name !== "empty";
    stateChecking.hidden = name !== "checking";
    stateError.hidden = name !== "error";
    stateResult.hidden = name !== "result";
  }

  function updateCharCounter() {
    // Count Unicode codepoints to match backend validation
    const len = Array.from(messageInput.value).length;
    charCount.textContent = len.toLocaleString() + " / 10,000";
    if (len > MAX_CHARS) {
      charCount.classList.add("over-limit");
      charError.textContent = "Message is over 10,000 characters. Please shorten it.";
      charError.hidden = false;
      btnCheck.disabled = true;
    } else {
      charCount.classList.remove("over-limit");
      charError.hidden = true;
      btnCheck.disabled = messageInput.value.trim().length === 0;
    }
  }

  function underlineClassForType(type) {
    if (type === "url") return "hl-url";
    if (type === "urgency" || type === "pressure") return "hl-urgency";
    if (type === "sender" || type === "customer_care") return "hl-phone";
    if (type === "payment_pin" || type === "credential_request" || type === "upfront_fee") {
      return "hl-payment";
    }
    return "hl-other";
  }

  function linkHighlightAndReason(index) {
    document.querySelectorAll(".hl-active").forEach(function (el) {
      el.classList.remove("hl-active");
    });
    document.querySelectorAll(".reason-active").forEach(function (el) {
      el.classList.remove("reason-active");
    });
    const mark = document.getElementById("hl-mark-" + index);
    const reason = document.getElementById("reason-item-" + index);
    if (mark) {
      mark.classList.add("hl-active");
      mark.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    if (reason) {
      reason.classList.add("reason-active");
    }
  }

  function renderHighlightedText(originalText, elements) {
    highlightedMessage.textContent = "";
    // Convert string to array of Unicode codepoints so Python indices align even after emoji/Devanagari
    const codepoints = Array.from(originalText);

    const indexed = elements
      .map(function (el, idx) {
        return { el: el, idx: idx + 1 };
      })
      .filter(function (item) {
        return item.el.end > item.el.start && item.el.start >= 0 && item.el.end <= codepoints.length;
      })
      .sort(function (a, b) {
        return a.el.start - b.el.start;
      });

    let cursor = 0;
    indexed.forEach(function (item) {
      if (item.el.start < cursor) {
        return; // skip overlapping span
      }
      if (item.el.start > cursor) {
        highlightedMessage.appendChild(
          document.createTextNode(codepoints.slice(cursor, item.el.start).join(""))
        );
      }

      const span = document.createElement("span");
      span.id = "hl-mark-" + item.idx;
      span.className = "hl-mark " + underlineClassForType(item.el.type);
      span.tabIndex = 0;
      span.setAttribute("role", "button");
      span.setAttribute("aria-label", "Highlight " + item.idx + ": " + item.el.type);
      span.appendChild(
        document.createTextNode(codepoints.slice(item.el.start, item.el.end).join(""))
      );

      const badge = document.createElement("span");
      badge.className = "hl-badge";
      badge.textContent = "[" + item.idx + "]";
      span.appendChild(badge);

      span.addEventListener("click", function () {
        linkHighlightAndReason(item.idx);
      });
      span.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          linkHighlightAndReason(item.idx);
        }
      });

      highlightedMessage.appendChild(span);
      cursor = item.el.end;
    });

    if (cursor < codepoints.length) {
      highlightedMessage.appendChild(
        document.createTextNode(codepoints.slice(cursor).join(""))
      );
    }
  }

  function renderResult(originalText, data) {
    const meta = VERDICT_META[data.status] || VERDICT_META.Inconclusive;
    verdictBanner.className = "verdict-banner " + meta.cls;
    verdictIcon.innerHTML = meta.svg; // Static trusted SVG icon only
    verdictWord.textContent = data.status;
    verdictHeadline.textContent = meta.headline;
    verdictSupporting.textContent = meta.supporting;

    basicChecksBanner.hidden = !(data.engine && data.engine.model === "none");

    actionsList.textContent = "";
    (data.recommended_actions || []).forEach(function (act) {
      const li = document.createElement("li");
      li.textContent = act;
      actionsList.appendChild(li);
    });

    btnMainAction.textContent = meta.button;
    btnMainAction.onclick = function () {
      if (data.status === "Scam") {
        dialogEmergency.showModal();
      } else if (data.status === "Safe") {
        messageInput.value = "";
        updateCharCounter();
        showPanelState("empty");
        messageInput.focus();
      } else if (data.status === "Inconclusive") {
        const details = document.querySelector(".optional-details");
        if (details) details.open = true;
        senderInput.focus();
      } else {
        dialogPrivacy.showModal();
      }
    };

    riskScoreValue.textContent = String(data.risk_score);
    meterFill.style.width = data.risk_score + "%";
    meterFill.className = "meter-fill";
    if (data.status === "Inconclusive") {
      meterFill.classList.add("band-inconclusive");
    } else if (data.risk_score >= 70) {
      meterFill.classList.add("band-high");
    } else if (data.risk_score >= 30) {
      meterFill.classList.add("band-caution");
    } else {
      meterFill.classList.add("band-low");
    }

    categoryValue.textContent = data.category;
    confidenceValue.textContent = data.confidence;

    renderHighlightedText(originalText, data.suspicious_elements || []);

    reasonsList.textContent = "";
    const elements = data.suspicious_elements || [];
    if (elements.length > 0) {
      noReasonsNote.hidden = true;
      elements.forEach(function (el, idx) {
        const li = document.createElement("li");
        li.id = "reason-item-" + (idx + 1);
        li.className = "reason-item";
        li.tabIndex = 0;

        const label = document.createElement("strong");
        label.textContent = "[" + (idx + 1) + " · " + el.type + "] ";
        li.appendChild(label);
        li.appendChild(document.createTextNode(el.reason));

        li.addEventListener("click", function () {
          linkHighlightAndReason(idx + 1);
        });
        reasonsList.appendChild(li);
      });
    } else {
      noReasonsNote.hidden = false;
      (data.explanation || []).forEach(function (line) {
        const li = document.createElement("li");
        li.className = "reason-item";
        li.textContent = line;
        reasonsList.appendChild(li);
      });
    }

    assumptionsList.textContent = "";
    (data.assumptions || []).forEach(function (item) {
      const li = document.createElement("li");
      li.textContent = item;
      assumptionsList.appendChild(li);
    });

    showPanelState("result");
    verdictBanner.focus();
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const text = messageInput.value;
    if (!text.trim() || Array.from(text).length > MAX_CHARS) {
      updateCharCounter();
      return;
    }

    showPanelState("checking");
    btnCheck.disabled = true;

    const payload = { text: text };
    if (channelSelect.value) payload.channel = channelSelect.value;
    if (senderInput.value.trim()) payload.sender = senderInput.value.trim();
    if (subjectInput.value.trim()) payload.subject = subjectInput.value.trim();

    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      if (!resp.ok) {
        const errData = await resp.json().catch(function () { return {}; });
        errorMessage.textContent = errData.detail || "Unable to check message right now. Your text is preserved.";
        showPanelState("error");
      } else {
        const data = await resp.json();
        renderResult(text, data);
      }
    } catch (_err) {
      errorMessage.textContent = "Network error while checking the message. Your text is still in the box.";
      showPanelState("error");
    } finally {
      updateCharCounter();
    }
  });

  btnClear.addEventListener("click", function () {
    messageInput.value = "";
    channelSelect.value = "";
    senderInput.value = "";
    subjectInput.value = "";
    updateCharCounter();
    showPanelState("empty");
    messageInput.focus();
  });

  messageInput.addEventListener("input", updateCharCounter);

  document.querySelectorAll(".sample-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const sample = SAMPLES[btn.dataset.sample];
      if (!sample) return;
      messageInput.value = sample.text;
      channelSelect.value = sample.channel;
      senderInput.value = sample.sender;
      subjectInput.value = sample.subject;
      updateCharCounter();
    });
  });

  document.getElementById("btn-emergency").addEventListener("click", function () {
    dialogEmergency.showModal();
  });
  document.getElementById("btn-result-emergency").addEventListener("click", function () {
    dialogEmergency.showModal();
  });
  document.getElementById("btn-how-it-works").addEventListener("click", function () {
    dialogPrivacy.showModal();
  });

  document.querySelectorAll(".close-dialog").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const dlg = document.getElementById(btn.dataset.close);
      if (dlg) dlg.close();
    });
  });

  document.getElementById("btn-theme").addEventListener("click", function () {
    const current = document.documentElement.getAttribute("data-theme");
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
  });

  updateCharCounter();
  showPanelState("empty");
})();
