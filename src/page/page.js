// The installer's page: asks the program for its state about every second,
// shows it, and sends back what's typed. The key after the address's # goes
// with every question, and nowhere else (src/page.rs).
"use strict";

(() => {
  const key = decodeURIComponent(location.hash.slice(1));
  const card = document.getElementById("card");
  const stepper = document.getElementById("stepper").children;
  const lost = document.getElementById("lost");
  const stop = document.getElementById("stop");
  const step3 = document.getElementById("step-3");
  const step4 = document.getElementById("step-4");

  /** How often to ask, and how long without an answer before saying so. */
  const EVERY_MS = 800;
  const LOST_MS = 15000;

  let shown = null;
  let sending = false;
  let failingSince = 0;
  let over = false;

  if (!/^[A-Za-z0-9_-]{16,128}$/.test(key)) {
    card.replaceChildren(document.getElementById("no-key").content.cloneNode(true));
    return;
  }

  function poll() {
    fetch("/state", { headers: { "X-Atelier-Key": key }, cache: "no-store" })
      .then((response) => {
        if (!response.ok) throw new Error(`status ${response.status}`);
        return response.json();
      })
      .then((state) => {
        failingSince = 0;
        lost.hidden = true;
        // Once it's over, a late answer from before doesn't bring a screen back.
        if (!over && (!shown || state.seq !== shown.seq)) show(state);
      })
      .catch(() => {
        if (!failingSince) failingSince = Date.now();
        else if (!over && Date.now() - failingSince > LOST_MS) lost.hidden = false;
      })
      .finally(() => {
        if (!over) setTimeout(poll, EVERY_MS);
      });
  }

  // Time in Settings isn't time the program didn't answer.
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) failingSince = 0;
  });

  function show(state) {
    const view = state.view;
    for (let index = 0; index < stepper.length; index++) {
      stepper[index].className = index < state.stage ? "done" : index === state.stage ? "now" : "";
    }
    const moving = shown && shown.view.screen === view.screen && !state.asking && !shown.asking;
    if (moving && (view.screen === "installing" || view.screen === "busy")) {
      fill(card, view);
    } else {
      build(view, state.asking, shown && shown.view.screen === view.screen);
    }
    if (view.screen === "done") installed(view);
    const changed = !shown || shown.view.screen !== view.screen;
    shown = state;
    if (changed) bringIntoView(view.screen === "done" ? step4 : step3);
    sending = false;
    if (["done", "stopped", "ended", "earlier-shortcut"].includes(view.screen)) over = true;
    stop.hidden = over;
  }

  function build(view, asking, again) {
    // What was typed, kept when the same screen comes back, with a problem.
    const kept = {};
    if (again) {
      for (const input of card.querySelectorAll("input[data-keep]")) kept[input.name] = input.value;
    }
    const screen = document.getElementById(view.screen);
    if (!screen) return;
    const content = screen.content.cloneNode(true);
    fill(content, view);
    card.replaceChildren(content);
    for (const [name, value] of Object.entries(kept)) {
      const input = card.querySelector(`input[name="${name}"]`);
      if (input) input.value = value;
    }
    wire(view);
    busy(!asking);
  }

  /** Done: step 3 is done, and step 4 holds the done screen. */
  function installed(view) {
    part(step3, "open").hidden = true;
    const row = part(step3, "installed");
    say(row, "installed", `${view.release} is installed`);
    row.hidden = false;
    step3.classList.add("past");
    step4.classList.remove("later");
    part(step4, "later").hidden = true;
    step4.querySelector("div").append(card);
  }

  /** The step that's under way, scrolled to when its screen changes, unless
   * it shows already: as when coming back from Settings. */
  function bringIntoView(step) {
    const top = step.getBoundingClientRect().top;
    if (top >= 0 && top < window.innerHeight * 0.4) return;
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    step.scrollIntoView({ block: "start", behavior: still ? "auto" : "smooth" });
  }

  function field(root, name) {
    return root.querySelector(`[data-field="${name}"]`);
  }

  function part(root, name) {
    return root.querySelector(`[data-part="${name}"]`);
  }

  function say(root, name, text) {
    const element = field(root, name);
    if (!element) return;
    element.textContent = text || "";
    element.hidden = !text;
  }

  function fill(root, view) {
    say(root, "problem", view.problem);
    switch (view.screen) {
      case "busy":
        say(root, "title", view.title);
        part(root, "bar").hidden = !view.bar;
        part(root, "wait").hidden = !!view.bar;
        if (view.bar) bar(root, view.bar);
        break;
      case "pair":
        say(root, "code", view.code.replace(/^(\d{3})(\d{3})$/, "$1 $2"));
        break;
      case "sign-in": {
        const password = part(root, "password");
        password.hidden = !view.password;
        password.querySelector("input").disabled = !view.password;
        part(root, "password-line").hidden = !view.password;
        part(root, "token-line").hidden = view.password;
        break;
      }
      case "code":
        // A text comes on this iPhone, and its keyboard offers the code.
        if (view.texted !== null) {
          say(root, "sent", `Apple texted a six-digit code to ${view.texted || "your phone"}. Enter it here when it comes.`);
        }
        root.querySelector('[data-action="text"]').hidden = !view.by_text;
        root.querySelector('[data-action="devices"]').hidden = !view.to_devices;
        break;
      case "question": {
        say(root, "title", view.title);
        const text = field(root, "text");
        text.replaceChildren(...view.text.map((line) => {
          const paragraph = document.createElement("p");
          paragraph.textContent = line;
          return paragraph;
        }));
        field(root, "options").replaceChildren(...view.options.map((option, index) => {
          const label = document.createElement("label");
          const radio = document.createElement("input");
          radio.type = "radio";
          radio.name = "pick";
          radio.value = String(index);
          label.append(radio, document.createTextNode(option));
          return label;
        }));
        say(root, "yes", view.yes);
        say(root, "no", view.no);
        break;
      }
      case "review":
        say(root, "release", view.release);
        say(root, "size", view.size);
        say(root, "app-id", view.app_id);
        break;
      case "installing":
        bar(root, view.bar);
        root.querySelector('[data-tick="signing"]').hidden = view.signed;
        root.querySelector('[data-tick="signed"]').hidden = !view.signed;
        root.querySelector('[data-tick="installing"]').hidden = !view.signed;
        break;
      case "done":
        part(root, "handed").hidden = !view.handed;
        break;
      case "stopped":
        say(root, "what", view.what);
        part(root, "apple-down").hidden = !view.apple_down;
        field(root, "next").replaceChildren(...view.next.map((line) => {
          const item = document.createElement("li");
          item.textContent = line;
          return item;
        }));
        break;
    }
  }

  function bar(root, progress) {
    field(root, "bar").style.width = `${progress.percent}%`;
    say(root, "bar-text", progress.text);
    say(root, "percent", `${progress.percent}%`);
  }

  function wire(view) {
    const form = card.querySelector("form[data-form]");
    if (form) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        const typed = {};
        for (const input of form.querySelectorAll("input[name]")) {
          if (!input.disabled) typed[input.name] = input.value;
        }
        if (view.screen === "code") typed.code = typed.code.replace(/\D/g, "");
        answer(typed, form.querySelector('button[type="submit"]'));
      });
    }
    const digits = card.querySelector(".digits-box input");
    if (digits) wireDigits(digits);
    for (const button of card.querySelectorAll("[data-action]")) {
      button.addEventListener("click", () => answer({ action: button.dataset.action }, button));
    }
    for (const button of card.querySelectorAll("[data-answer]")) {
      button.addEventListener("click", () => {
        if (button.dataset.answer === "no") return answer({ yes: false }, button);
        const picked = card.querySelector('input[name="pick"]:checked');
        if (view.options && view.options.length && !picked) return;
        answer(picked ? { yes: true, pick: Number(picked.value) } : { yes: true }, button);
      });
    }
  }

  /** Apple's code: one field, shown as six boxes. */
  function wireDigits(input) {
    const boxes = card.querySelectorAll(".digits i");
    const draw = () => {
      input.value = input.value.replace(/\D/g, "").slice(0, 6);
      boxes.forEach((box, index) => {
        box.textContent = input.value[index] || "";
        box.classList.toggle("focus",
          document.activeElement === input && index === Math.min(input.value.length, 5));
      });
    };
    for (const event of ["input", "focus", "blur"]) input.addEventListener(event, draw);
    draw();
  }

  function busy(on) {
    for (const control of card.querySelectorAll("button, input")) {
      if (on) {
        control.dataset.wasDisabled = control.disabled ? "1" : "";
        control.disabled = true;
      } else if (control.dataset.wasDisabled !== undefined) {
        control.disabled = control.dataset.wasDisabled === "1";
        delete control.dataset.wasDisabled;
      }
    }
  }

  /** Sends `fields` as the answer; `button`, the one tapped, waits meanwhile. */
  function answer(fields, button) {
    if (sending || !shown || !shown.asking) return;
    sending = true;
    busy(true);
    button.classList.add("working");
    const again = () => {
      sending = false;
      busy(false);
      button.classList.remove("working");
    };
    const seq = shown.seq;
    fetch("/answer", {
      method: "POST",
      headers: { "X-Atelier-Key": key, "Content-Type": "application/json" },
      body: JSON.stringify({ seq, answer: fields }),
      cache: "no-store",
    })
      .then((response) => response.json())
      .then((reply) => {
        if (!reply.taken && shown && shown.seq === seq) again();
      })
      .catch(() => {
        if (shown && shown.seq === seq) again();
      });
  }

  // Stop the installer: asks first, in place. The installer answers with
  // the ended screen, then ends.
  const asking = stop.querySelector('[data-stop-part="ask"]');
  const link = stop.querySelector('[data-stop="ask"]');
  const toggle = (open) => {
    asking.hidden = !open;
    link.hidden = open;
  };
  link.addEventListener("click", () => toggle(true));
  stop.querySelector('[data-stop="keep"]').addEventListener("click", () => toggle(false));
  const confirm = stop.querySelector('[data-stop="stop"]');
  confirm.addEventListener("click", () => {
    if (confirm.disabled) return;
    confirm.disabled = true;
    confirm.classList.add("working");
    fetch("/stop", { method: "POST", headers: { "X-Atelier-Key": key }, cache: "no-store" })
      .then((response) => {
        if (!response.ok) throw new Error(`status ${response.status}`);
        return response.json();
      })
      .then((state) => {
        lost.hidden = true;
        show(state);
      })
      .catch(() => {
        confirm.disabled = false;
        confirm.classList.remove("working");
      });
  });

  poll();
})();
