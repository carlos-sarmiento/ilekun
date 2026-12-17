// Ilekun operator UI: confirmations, copy buttons, live assignment
// toggles, in-place table sorting and auto-applied filters. Every page
// works without it.
"use strict";

(function () {
  document.documentElement.classList.add("js");
  var csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

  document.addEventListener("submit", function (event) {
    var form = event.target;
    var message = form.getAttribute("data-confirm");
    if (message && !window.confirm(message)) {
      event.preventDefault();
      return;
    }
    if (form.hasAttribute("data-toggle")) {
      event.preventDefault();
      toggle(form);
      return;
    }
    if (form.hasAttribute("data-grant-toggle")) {
      event.preventDefault();
      toggleToolGrant(form);
      return;
    }
    var busy = form.querySelector("button[data-busy]");
    if (busy) {
      // Let the submission start before disabling the button.
      setTimeout(function () {
        busy.disabled = true;
        busy.textContent = busy.getAttribute("data-busy");
      }, 0);
    }
  });

  function toggle(form) {
    var button = form.querySelector("button");
    var assign = form.elements.assign.value === "1";
    button.disabled = true;
    fetch("/api/assignments", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Ilekun-CSRF": csrf },
      body: JSON.stringify({
        principal: form.elements.principal.value,
        server: form.elements.server.value,
        assigned: assign
      })
    }).then(function (response) {
      return response.json().then(function (body) {
        if (!response.ok) {
          throw new Error(body.error || "request failed");
        }
        return body;
      });
    }).then(function (body) {
      var principal = form.elements.principal.value;
      var server = form.elements.server.value;
      form.elements.assign.value = body.assigned ? "0" : "1";
      button.classList.toggle("on", body.assigned);
      button.setAttribute("aria-pressed", body.assigned ? "true" : "false");
      button.title = body.assigned ? "Unassign " + server + " from " + principal : "Assign " + server + " to " + principal;
    }).catch(function (err) {
      window.alert("Could not change the assignment: " + err.message);
    }).finally(function () {
      button.disabled = false;
    });
  }

  // Tool grants matrix: like an assignment toggle, but a tool has at most
  // one grant, so ticking one cell clears the rest of its row.
  function toggleToolGrant(form) {
    var row = form.closest("tr");
    var tool = row.getAttribute("data-tool");
    var input = form.querySelector('input[name^="grant:"]');
    var buttons = row.querySelectorAll("button.toggle");
    var alias = location.pathname.split("/")[2];
    buttons.forEach(function (b) { b.disabled = true; });
    fetch("/api/servers/" + encodeURIComponent(alias) + "/tool-grants", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Ilekun-CSRF": csrf },
      body: JSON.stringify({ tool: tool, grant: input.value, read_only: row.getAttribute("data-read-only") === "1" })
    }).then(function (response) {
      return response.json().then(function (body) {
        if (!response.ok) {
          throw new Error(body.error || "request failed");
        }
        return body;
      });
    }).then(function (body) {
      var before = row.getAttribute("data-needs");
      row.querySelectorAll("form[data-grant-toggle]").forEach(function (f) {
        var b = f.querySelector("button");
        var grant = b.getAttribute("data-grant");
        var on = grant === body.assigned;
        b.classList.toggle("on", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
        b.title = on ? "Take " + grant + " from " + tool : "Give " + tool + " " + grant;
        f.querySelector('input[name^="grant:"]').value = on ? "" : grant;
      });
      var note = row.querySelector("[data-needs-note]");
      if (note) {
        note.textContent = (body.assigned ? "needs " : "default: needs ") + body.needs;
      }
      row.setAttribute("data-needs", body.needs);
      // The column counts cover listed tools only.
      if (!row.classList.contains("stale")) {
        bumpCount(before, -1);
        bumpCount(body.needs, 1);
      }
    }).catch(function (err) {
      window.alert("Could not change the tool's grant: " + err.message);
    }).finally(function () {
      buttons.forEach(function (b) { b.disabled = false; });
    });
  }

  function bumpCount(grant, by) {
    var count = grant && document.querySelector('[data-count="' + grant + '"]');
    if (count) {
      var n = Number(count.getAttribute("data-n")) + by;
      count.setAttribute("data-n", String(n));
      count.textContent = n + (n === 1 ? " tool" : " tools");
    }
  }

  var grantFilter = document.querySelector("[data-grant-filter]");
  if (grantFilter) {
    var grantRows = Array.prototype.slice.call(document.querySelectorAll("#grant-matrix tbody tr[data-tool]"));
    var grantCount = document.querySelector("[data-grant-count]");
    grantFilter.addEventListener("input", function () {
      var q = grantFilter.value.trim().toLowerCase();
      var shown = 0;
      grantRows.forEach(function (r) {
        var on = !q || (r.getAttribute("data-search") || "").toLowerCase().indexOf(q) !== -1;
        r.hidden = !on;
        if (on) { shown++; }
      });
      grantCount.textContent = q ? shown + " of " + grantRows.length + " tools" : grantRows.length + " tools";
    });
    // The filter shares the add-grant form; Enter in it must not submit.
    grantFilter.addEventListener("keydown", function (event) {
      if (event.key === "Enter") { event.preventDefault(); }
    });
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-copy]");
    if (!button) {
      return;
    }
    var source = document.getElementById(button.getAttribute("data-copy"));
    if (!source || !navigator.clipboard) {
      return;
    }
    navigator.clipboard.writeText(source.textContent.trim()).then(function () {
      var label = button.textContent;
      button.textContent = "Copied";
      setTimeout(function () { button.textContent = label; }, 1500);
    });
  });

  // Sortable tables: the header links sort on the server; with script the
  // rows are reordered in place, by the same values and tie-break (the
  // first column, ascending), and the URL follows.
  document.querySelectorAll("table[data-sortable]").forEach(function (table) {
    var headers = Array.prototype.slice.call(table.querySelectorAll("thead th"));
    var tbody = table.tBodies[0];
    headers.forEach(function (th, index) {
      var link = th.querySelector("a.sort");
      if (!link) {
        return;
      }
      link.addEventListener("click", function (event) {
        event.preventDefault();
        var desc = th.getAttribute("aria-sort") === "ascending";
        var numeric = link.hasAttribute("data-num");
        var rows = Array.prototype.slice.call(tbody.rows);
        rows.sort(function (a, b) {
          var va = a.cells[index].getAttribute("data-v") || "";
          var vb = b.cells[index].getAttribute("data-v") || "";
          var c = numeric ? Number(va) - Number(vb) : (va < vb ? -1 : va > vb ? 1 : 0);
          c = c < 0 ? -1 : c > 0 ? 1 : 0;
          if (desc) {
            c = -c;
          }
          if (c === 0) {
            var ka = a.cells[0].getAttribute("data-v") || "";
            var kb = b.cells[0].getAttribute("data-v") || "";
            c = ka < kb ? -1 : ka > kb ? 1 : 0;
          }
          return c;
        });
        rows.forEach(function (row) { tbody.appendChild(row); });
        headers.forEach(function (other) {
          other.removeAttribute("aria-sort");
          var l = other.querySelector("a.sort");
          if (l) {
            l.href = "/servers?sort=" + l.getAttribute("data-sort") + "&dir=asc";
          }
        });
        th.setAttribute("aria-sort", desc ? "descending" : "ascending");
        link.href = "/servers?sort=" + link.getAttribute("data-sort") + "&dir=" + (desc ? "asc" : "desc");
        var key = document.getElementById("sort-key");
        if (key) {
          key.value = link.getAttribute("data-sort");
          key.form.elements.dir.value = desc ? "desc" : "asc";
        }
        if (window.history && history.replaceState) {
          history.replaceState(null, "", "?sort=" + link.getAttribute("data-sort") + "&dir=" + (desc ? "desc" : "asc"));
        }
      });
    });
  });

  // Filter forms apply as soon as a choice changes, leaving empty choices
  // out of the URL.
  document.querySelectorAll("form[data-autosubmit]").forEach(function (form) {
    form.addEventListener("change", function () {
      Array.prototype.forEach.call(form.elements, function (el) {
        if (el.name && !el.value) {
          el.disabled = true;
        }
      });
      form.submit();
    });
    var apply = form.querySelector("[data-nojs]");
    if (apply) {
      apply.hidden = true;
    }
  });

  // Nebartva-authorized servers are always HTTP.
  document.querySelectorAll("form.def").forEach(function (form) {
    form.addEventListener("change", function (event) {
      if (event.target.name === "kind" && event.target.value === "nebartva") {
        var http = form.querySelector('input[name="transport"][value="http"]');
        if (http) {
          http.checked = true;
        }
      }
    });
  });
  // Identity filter on the assignments matrix: a multi-select picker.
  // Columns hide as boxes are ticked; the URL and the toggle
  // forms keep the filter.
  var filter = document.querySelector("form[data-matrix-filter]");
  if (filter) {
    var picker = filter.querySelector("[data-picker]");
    var boxes = Array.prototype.slice.call(filter.querySelectorAll('input[type="checkbox"][name="id"]'));
    var summaryText = filter.querySelector("[data-picker-summary]");
    var count = filter.querySelector("[data-filter-count]");
    var clear = filter.querySelector("[data-filter-clear]");
    var empty = document.querySelector("[data-filter-empty]");
    var wrap = document.querySelector("[data-matrix-wrap]");
    var heads = Array.prototype.slice.call(document.querySelectorAll("table.matrix thead th[data-principal]"));

    var apply = function () {
      var picked = {};
      var pickedList = [];
      boxes.forEach(function (b) { if (b.checked) { picked[b.value] = true; pickedList.push(b.value); } });
      // Column order, matching the server's label.
      var any = pickedList.length > 0;
      var visible = {};
      var shown = 0;
      var prevOwner = null;
      heads.forEach(function (th) {
        var on = !any || picked[th.dataset.principal];
        th.hidden = !on;
        var start = on && th.dataset.owner !== prevOwner;
        th.classList.toggle("group-start", start);
        visible[th.dataset.principal] = on ? (start ? "start" : "on") : "";
        if (on) { shown++; prevOwner = th.dataset.owner; }
      });
      document.querySelectorAll("table.matrix td[data-principal]").forEach(function (td) {
        var v = visible[td.dataset.principal];
        td.hidden = !v;
        td.classList.toggle("group-start", v === "start");
      });
      summaryText.textContent = !any ? "All identities" :
        pickedList.length <= 2 ? pickedList.join(", ") : pickedList.length + " selected";
      count.textContent = shown === heads.length ? heads.length + " identities" : shown + " of " + heads.length + " identities";
      empty.hidden = shown !== 0;
      wrap.hidden = shown === 0;
      var params = new URLSearchParams();
      pickedList.slice().sort().forEach(function (id) { params.append("id", id); });
      var query = params.toString();
      clear.hidden = !query;
      document.querySelectorAll("input[data-keep]").forEach(function (i) { i.value = query ? "?" + query : ""; });
      history.replaceState(null, "", location.pathname + (query ? "?" + query : ""));
    };

    filter.addEventListener("submit", function (event) { event.preventDefault(); apply(); picker.open = false; });
    boxes.forEach(function (b) { b.addEventListener("change", apply); });
    filter.querySelector("[data-pick-all]").addEventListener("click", function () {
      boxes.forEach(function (b) { b.checked = true; }); apply();
    });
    filter.querySelector("[data-pick-none]").addEventListener("click", function () {
      boxes.forEach(function (b) { b.checked = false; }); apply();
    });
    clear.addEventListener("click", function (event) {
      event.preventDefault();
      boxes.forEach(function (b) { b.checked = false; });
      apply();
    });
    document.addEventListener("click", function (event) {
      if (picker.open && !picker.contains(event.target)) picker.open = false;
    });
    picker.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && picker.open) {
        picker.open = false;
        picker.querySelector("summary").focus();
      }
    });
  }
})();