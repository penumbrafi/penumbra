(function () {
  function detectTheme() {
    var cls = document.documentElement.className || "";
    if (/\b(light|rust)\b/.test(cls)) {
      return "default";
    }
    return "dark";
  }

  function renderMermaidDiagrams() {
    if (typeof window.mermaid === "undefined") {
      return;
    }
    var blocks = document.querySelectorAll("pre > code.language-mermaid");
    if (!blocks.length) {
      return;
    }
    var containers = [];
    for (var i = 0; i < blocks.length; i++) {
      var code = blocks[i];
      var pre = code.parentNode;
      if (!pre || !pre.parentNode) {
        continue;
      }
      var div = document.createElement("div");
      div.className = "mermaid";
      div.textContent = code.textContent || "";
      pre.parentNode.replaceChild(div, pre);
      containers.push(div);
    }
    window.mermaid.initialize({
      startOnLoad: false,
      theme: detectTheme(),
      securityLevel: "loose",
    });
    if (typeof window.mermaid.run === "function") {
      window.mermaid.run({ nodes: containers });
    } else if (typeof window.mermaid.init === "function") {
      window.mermaid.init(undefined, containers);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", renderMermaidDiagrams);
  } else {
    renderMermaidDiagrams();
  }
})();
