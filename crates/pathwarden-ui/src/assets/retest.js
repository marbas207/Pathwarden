// The run page's side of retesting. Each open finding's row in the embedded
// report has a Retest button; a click there sends this page one message,
// { type: "pathwarden:retest", fingerprint }. It is accepted only from the
// report's frame, only for a well-formed fingerprint of one of this run's
// open findings (listed by the server on the dialog), and it only opens the
// Retest dialog: nothing runs until the user confirms there. With the
// built-in collector the dialog re-reads the finding's objects; the
// password goes only into the body of the one POST and is cleared from the
// form right after. The result goes back to the frame as plain values.
(function () {
  "use strict";
  // Bidi controls shown, not obeyed, as the server's pages show them
  // (pathwarden_core::text::is_bidi_control).
  function visible(s) {
    return String(s == null ? "" : s).replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g, function (c) {
      return "\\u{" + c.charCodeAt(0).toString(16) + "}";
    });
  }
  var dialog = document.getElementById("rt-dialog");
  if (!dialog) return;
  function $(id) { return document.getElementById(id); }

  var run = dialog.getAttribute("data-run");
  var builtin = dialog.getAttribute("data-builtin") === "1";
  var findings = {};
  try { findings = JSON.parse(dialog.getAttribute("data-findings")) || {}; } catch (e) { findings = {}; }
  var own = Object.prototype.hasOwnProperty;
  var form = $("rt-form");
  var current = null; // the fingerprint being retested
  var busy = false;
  // As the server checks them: PW-003-0123456789abcdef.
  var FINGERPRINT = /^PW-[A-Za-z0-9-]{1,61}$/;

  var history = dialog.getAttribute("data-history") === "1";

  function credVisible() {
    var pw = form.querySelector('input[name="auth"][value="password"]');
    var other = form.querySelector('.rt-dom-cred:not([hidden])');
    $("rt-cred").hidden = !(pw && pw.checked);
    if ((pw && pw.checked) || other) $("rt-ldaps").checked = true;
    // As the Windows account, Windows' own SMB client signs: no checkbox.
    $("rt-smb-signing").parentNode.hidden = !((pw && pw.checked) || other);
  }

  // The domains line: "From a and b (forest trust), each through its own
  // domain controller." Its last word stays with the ⓘ and Change.
  function sourceLine(doms) {
    var names = doms.map(function (d) { return d.d + (d.t ? " (" + d.t + ")" : ""); });
    var text;
    if (names.length <= 1) {
      text = "From " + (names[0] || "the finding's domain") + ".";
    } else {
      var list = names.slice(0, -1).join(", ") + " and " + names[names.length - 1];
      text = "From " + list + ", each through its own domain controller.";
    }
    var cut = text.lastIndexOf(" ");
    $("rt-src-text").textContent = text.slice(0, cut);
    $("rt-src-last").textContent = text.slice(cut + 1);
  }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  // One row per domain: its domain controller, and another account for it.
  function domainRows(doms) {
    var box = $("rt-doms");
    box.textContent = "";
    doms.forEach(function (d) {
      var row = el("div", "rt-dom");
      row.setAttribute("data-domain", d.d);
      var name = el("div", "rt-dom-name");
      name.appendChild(el("code", null, d.d));
      if (d.t) name.appendChild(el("span", "rt-dom-tag", d.t));
      row.appendChild(name);
      var dc = el("input", "rt-dom-dc");
      dc.spellcheck = false;
      dc.placeholder = "Domain controller (found through DNS)";
      dc.value = d.s || "";
      dc.setAttribute("aria-label", "Domain controller for " + d.d);
      row.appendChild(dc);
      var other = el("button", "rt-link rt-dom-other", "Other account");
      other.type = "button";
      other.setAttribute("aria-expanded", "false");
      row.appendChild(other);
      var cred = el("div", "rt-grid rt-dom-cred");
      cred.hidden = true;
      var lu = el("label", null, "User");
      var user = el("input", "rt-dom-user");
      user.spellcheck = false;
      user.placeholder = d.d.split(".")[0].toUpperCase() + "\\svc-pathwarden";
      lu.appendChild(user);
      var lp = el("label", null, "Password");
      var pass = el("input", "rt-dom-password");
      pass.type = "password";
      pass.autocomplete = "new-password";
      lp.appendChild(pass);
      cred.appendChild(lu);
      cred.appendChild(lp);
      row.appendChild(cred);
      other.addEventListener("click", function () {
        cred.hidden = !cred.hidden;
        other.setAttribute("aria-expanded", cred.hidden ? "false" : "true");
        if (cred.hidden) { user.value = ""; pass.value = ""; }
        credVisible();
      });
      box.appendChild(row);
    });
  }

  function showMore(on) {
    $("rt-more").hidden = !on;
    $("rt-change").setAttribute("aria-expanded", on ? "true" : "false");
  }
  if (form) {
    $("rt-change").addEventListener("click", function () { showMore($("rt-more").hidden); });
  }
  if (form) credVisible();
  if (form) {
    form.querySelectorAll('input[name="auth"]').forEach(function (r) { r.addEventListener("change", credVisible); });
    if (dialog.getAttribute("data-windows") !== "1") {
      // The current Windows account is Windows only.
      var cur = form.querySelector('input[name="auth"][value="current"]');
      if (cur) { cur.disabled = true; cur.parentNode.classList.add("off"); }
    }
  }

  function showResult(kind, title, lines) {
    var box = $("rt-result");
    box.hidden = false;
    box.className = "rt-result " + kind;
    box.textContent = "";
    var h = document.createElement("strong");
    h.textContent = title;
    box.appendChild(h);
    if (lines && lines.length) {
      var ul = document.createElement("ul");
      lines.forEach(function (l) { var li = document.createElement("li"); li.textContent = l; ul.appendChild(li); });
      box.appendChild(ul);
    }
  }

  function open(fp) {
    var f = findings[fp];
    current = fp;
    $("rt-d-title").textContent = visible(f.title);
    $("rt-result").hidden = true;
    var targetable = builtin && f.t === 1;
    $("rt-targeted").hidden = !targetable;
    $("rt-submit").hidden = !targetable;
    var why = $("rt-why");
    if (!targetable) {
      why.hidden = false;
      why.textContent = !builtin
        ? "This version of Pathwarden can't collect, so it can't re-read single objects. Upload a new collection or collect again to retest."
        : f.why;
    } else {
      why.hidden = true;
      var n = Number(f.n), c = Number(f.c) || 0;
      var text = "Re-reads " + n + (n === 1 ? " object" : " objects") + " from Active Directory.";
      if (c > 0) {
        text += " Also reads sessions on " + (c === 1 ? "1 computer" : c + " computers") +
          " (needs a user and password).";
      }
      // A held finding: one line saying what this retest can check.
      if (typeof f.h === "string" && f.h) text = f.h + " " + text;
      $("rt-objects").textContent = text;
      // The finding's own domains, refilled each time: nothing carries
      // over from another finding.
      var doms = Array.isArray(f.doms) ? f.doms.filter(function (d) { return d && typeof d.d === "string"; }) : [];
      sourceLine(doms);
      domainRows(doms);
      // A run from the history names no domain controller: each is typed.
      showMore(history && doms.some(function (d) { return !d.s; }));
      credVisible();
    }
    if (dialog.showModal) dialog.showModal(); else dialog.setAttribute("open", "");
  }

  // A finding's Retest button in the report.
  window.addEventListener("message", function (e) {
    var frame = $("report-frame");
    if (!frame || e.source !== frame.contentWindow) return;
    var m = e.data;
    if (!m || typeof m !== "object" || m.type !== "pathwarden:retest") return;
    var fp = m.fingerprint;
    if (typeof fp !== "string" || fp.length > 64 || !FINGERPRINT.test(fp) || !own.call(findings, fp)) return;
    // One at a time: a click while a dialog is open (or a retest is
    // running) is ignored.
    if (busy || Array.prototype.some.call(document.querySelectorAll("dialog"), function (d) { return d.open; })) return;
    open(fp);
  });

  // The result, back to the report's row (an opaque origin, hence "*": the
  // message holds only this result). Only while the frame still shows the
  // report: app.js marks data-live="0" when it navigated on its own (the
  // report's links open new tabs, so that should not happen). The frame's
  // address can't be read across origins, so this is the check we have.
  function tellReport(fp, j) {
    var frame = $("report-frame");
    if (!frame || !frame.contentWindow || frame.getAttribute("data-live") !== "1") return;
    frame.contentWindow.postMessage({
      type: "pathwarden:retest-result",
      fingerprint: fp,
      verdict: j.verdict,
      detail: typeof j.detail === "string" ? j.detail : "",
      domains: typeof j.domain_summary === "string" ? j.domain_summary : "",
      at: Number(j.at)
    }, "*");
  }

  if (!form) return;
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (!current || busy) return;
    var submit = $("rt-submit");
    var auth = form.querySelector('input[name="auth"]:checked');
    // Each domain's row: its domain controller, and its own account when
    // one is given. Passwords go only into this one request.
    var domains = [];
    Array.prototype.forEach.call(document.querySelectorAll("#rt-doms .rt-dom"), function (row) {
      var d = { domain: row.getAttribute("data-domain"), server: row.querySelector(".rt-dom-dc").value.trim() || null };
      var cred = row.querySelector(".rt-dom-cred");
      var u = row.querySelector(".rt-dom-user"), p = row.querySelector(".rt-dom-password");
      if (!cred.hidden && u.value.trim()) {
        d.user = u.value.trim();
        d.password = p.value;
      }
      p.value = "";
      domains.push(d);
    });
    var body = {
      fingerprint: current,
      domains: domains,
      auth: auth ? auth.value : "current",
      user: $("rt-user").value.trim(),
      ldaps: $("rt-ldaps").checked,
      // Opt-outs, so a missing answer means the safe default.
      allow_ntlm: !$("rt-kerberos-only").checked,
      allow_unsigned_smb: !$("rt-smb-signing").checked
    };
    if (body.auth === "password") body.password = $("rt-password").value;
    $("rt-password").value = "";
    busy = true;
    submit.disabled = true;
    submit.classList.add("busy");
    var hosts = body.auth === "password" && Number((findings[current] || {}).c) > 0;
    showResult("working", hosts ? "Re-reading the objects and the computers on its path…" : "Re-reading the objects…", []);
    var fp = current;
    fetch("/api/runs/" + encodeURIComponent(run) + "/retest", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    })
      .then(function (r) { return r.text().then(function (t) { return { ok: r.ok, text: t }; }); })
      .then(function (r) {
        var j = {};
        try { j = JSON.parse(r.text); } catch (e2) {}
        // No domain could be read: can't tell, and nothing was recorded.
        if (!r.ok && j.verdict === "cant_tell") {
          showResult("unknown", j.label || "Can't tell", (j.domain_lines || []).concat(j.details || []));
          return;
        }
        if (!r.ok) throw new Error(j.error || "The retest failed.");
        var kind = j.verdict === "fixed" ? "fixed" : j.verdict === "still_open" ? "open" : "unknown";
        var title = j.verdict === "fixed" ? "Fixed" : j.label;
        // Each domain, the details, then what was read (the server's
        // sentences).
        var lines = (j.domain_lines || []).concat(j.details || [], j.lines || []);
        showResult(kind, title, lines);
        tellReport(fp, j);
      })
      .catch(function (err) {
        // No answer at all: say so, not the browser's words.
        var said = err instanceof TypeError ? "Pathwarden isn't answering. Is it still running?" : err.message;
        showResult("error", "Couldn't retest.", [said]);
      })
      .then(function () { busy = false; submit.disabled = false; submit.classList.remove("busy"); });
  });
})();
