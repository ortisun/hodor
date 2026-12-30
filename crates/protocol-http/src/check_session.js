"use strict";
(function () {
  var known = {};
  // Under /tenants/ the page is at the installation's address; anywhere else it
  // is at a tenant's own host, where the cookie has the __Host- prefix.
  var named =
    location.pathname.indexOf("/tenants/") === 0
      ? "__Secure-hodor_browser_state="
      : "__Host-hodor_browser_state=";
  function browserState() {
    var cookies = document.cookie ? document.cookie.split("; ") : [];
    for (var i = 0; i < cookies.length; i++) {
      if (cookies[i].indexOf(named) === 0) {
        return cookies[i].substring(named.length);
      }
    }
    return "";
  }
  function registered(client, origin) {
    var key = client + " " + origin;
    if (!known[key]) {
      var query = new URLSearchParams({ client_id: client, origin: origin });
      known[key] = fetch(location.pathname + "/origin?" + query.toString(), {
        credentials: "omit",
        cache: "no-store"
      })
        .then(function (answer) {
          return answer.ok ? answer.json() : { registered: false };
        })
        .then(function (body) {
          return body.registered === true;
        })
        .catch(function () {
          delete known[key];
          return false;
        });
    }
    return known[key];
  }
  function hex(buffer) {
    return Array.prototype.map
      .call(new Uint8Array(buffer), function (byte) {
        return ("0" + byte.toString(16)).slice(-2);
      })
      .join("");
  }
  window.addEventListener("message", function (event) {
    var origin = event.origin;
    var source = event.source;
    if (!source || origin === "null") {
      return;
    }
    function answer(word) {
      source.postMessage(word, origin);
    }
    var message = typeof event.data === "string" ? event.data : "";
    var space = message.lastIndexOf(" ");
    var client = message.substring(0, space);
    var sessionState = message.substring(space + 1);
    var dot = sessionState.lastIndexOf(".");
    var salt = sessionState.substring(dot + 1);
    if (space < 1 || dot < 1 || salt === "") {
      answer("error");
      return;
    }
    registered(client, origin)
      .then(function (yes) {
        if (!yes) {
          answer("error");
          return;
        }
        var text = client + " " + origin + " " + browserState() + " " + salt;
        return crypto.subtle
          .digest("SHA-256", new TextEncoder().encode(text))
          .then(function (digest) {
            answer(hex(digest) + "." + salt === sessionState ? "unchanged" : "changed");
          });
      })
      .catch(function () {
        answer("error");
      });
  });
})();
