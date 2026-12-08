// Adds a copy button to every code block. Without JavaScript the page is unchanged.
"use strict";

const ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">';
const COPY = ICON + '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/></svg>';
const DONE = ICON + '<path d="m5 13 4 4L19 7"/></svg>';

// Shell comments are left out: an interactive zsh passes "#" on as an argument.
function commands(block) {
  const copy = block.cloneNode(true);
  if (!block.hasAttribute("data-keep-comments")) {
    copy.querySelectorAll(".c").forEach((comment) => comment.remove());
  }
  return copy.textContent.replace(/[ \t]+$/gm, "").replace(/\n{2,}/g, "\n").trim();
}

if (navigator.clipboard) {
  document.querySelectorAll("pre:not(.out)").forEach((block) => {
    const box = document.createElement("div");
    const button = document.createElement("button");
    box.className = "code";
    button.type = "button";
    const show = (icon, label) => {
      button.innerHTML = icon;
      button.title = label;
      button.setAttribute("aria-label", label);
    };
    show(COPY, "Copy");
    button.addEventListener("click", () => {
      navigator.clipboard.writeText(commands(block)).then(() => {
        show(DONE, "Copied");
        setTimeout(() => show(COPY, "Copy"), 1500);
      });
    });
    block.replaceWith(box);
    box.append(block, button);
  });
}
