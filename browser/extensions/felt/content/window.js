/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

"use strict";

const { E10SUtils } = ChromeUtils.importESModule(
  "resource://gre/modules/E10SUtils.sys.mjs"
);

const lazy = {};

ChromeUtils.defineESModuleGetters(lazy, {
  ConsoleClient: "resource:///modules/enterprise/ConsoleClient.sys.mjs",
  FeltCommon: "chrome://felt/content/FeltCommon.sys.mjs",
  FeltStorage: "resource:///modules/FeltStorage.sys.mjs",
});

// Will at least make move forward marionette
Services.obs.notifyObservers(window, "browser-delayed-startup-finished");

async function connectToConsole(email) {
  const posture = await lazy.ConsoleClient.sendDevicePosture();
  if (!posture) {
    // TODO: Currently we don't check the posture yet. In the future we need to handle rejected device posture
    return;
  }

  let browser = document.getElementById("browser");

  let oa = E10SUtils.predictOriginAttributes({ browser });
  browser.setAttribute("maychangeremoteness", "true");

  const ssoLoginURI = lazy.ConsoleClient.constructSsoLoginURI(
    email,
    posture.posture
  );

  browser.setAttribute(
    "remoteType",
    E10SUtils.getRemoteTypeForURI(
      ssoLoginURI.spec,
      /* remote */ true,
      /* fission */ true,
      E10SUtils.WEB_REMOTE_TYPE,
      null,
      oa
    )
  );
  console.debug(
    `FeltExtension: creating contentPrincipal with privateBrowsingId=${lazy.FeltCommon.PRIVATE_BROWSING_ID}`
  );
  const contentPrincipal =
    Services.scriptSecurityManager.createContentPrincipal(ssoLoginURI, {
      privateBrowsingId: lazy.FeltCommon.PRIVATE_BROWSING_ID,
    });
  console.debug(
    `FeltExtension: created contentPrincipal with privateBrowsingId=${contentPrincipal.privateBrowsingId}`
  );
  console.debug("Load SSO URI: ", ssoLoginURI);
  browser.fixupAndLoadURIString(ssoLoginURI.spec, {
    triggeringPrincipal: contentPrincipal,
  });

  document.querySelector(".felt-login__email-pane").classList.add("is-hidden");
  document.querySelector(".felt-login__sso").classList.remove("is-hidden");

  const ssoBrowsingContext = document.querySelector("browser");
  ssoBrowsingContext.focus();
}

async function listenFormEmailSubmission() {
  const signInBtn = document.getElementById("felt-form__sign-in-btn");
  const emailInput = document.getElementById("felt-form__email");

  const lastUsedUserEmail = lazy.FeltStorage.getLastSignedInUser();
  if (lastUsedUserEmail) {
    emailInput.value = lastUsedUserEmail;
    signInBtn.disabled = false;
  }

  emailInput.addEventListener("input", () => {
    signInBtn.disabled = emailInput.value.trim() === "";
  });

  // <moz-button> does not trigger the native "submit" event on <form>
  // so we manually handle submission on button click and when Enter is pressed
  signInBtn.addEventListener("click", () => {
    connectToConsole(emailInput.value);
  });
  emailInput.addEventListener("keydown", e => {
    if (e.key === "Enter" && !signInBtn.disabled) {
      e.preventDefault();
      connectToConsole(emailInput.value);
    }
  });
}

function setupMarionetteEnvironment() {
  window.gBrowser = {
    get selectedBrowser() {
      let rv = document.getElementById("browser");
      return rv;
    },

    get tabs() {
      let ts = [
        {
          linkedBrowser: this.selectedBrowser,
        },
      ];
      return ts;
    },

    get selectedTab() {
      return this.tabs[0];
    },

    set selectedTab(tab) {
      // Synthesize a custom TabSelect event to indicate that a tab has been
      // selected even when we don't change it.
      const event = new window.CustomEvent("TabSelect", {
        bubbles: true,
        cancelable: false,
        detail: {
          previousTab: this.selectedTab,
        },
      });

      window.document.dispatchEvent(event);
    },

    getTabForBrowser() {
      return window;
    },

    addEventListener() {
      this.selectedBrowser.addEventListener(...arguments);
    },

    removeEventListener() {
      this.selectedBrowser.removeEventListener(...arguments);
    },
  };

  // Last notification required for marionette to work
  Services.obs.notifyObservers(window, "browser-idle-startup-tasks-finished");
}

/**
 * Rotating DNA double helix animation with ATGC base pairs.
 */
class LoadingAnimation {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.animationId = null;
    this.cx = canvas.width / 2;
    this.cy = canvas.height / 2;

    this.helixRadius = 30;
    this.verticalSpacing = 10;
    this.nodeCount = 28;
    this.nodeRadius = 5;

    this.bases = {
      A: { r: 99, g: 102, b: 241 },
      T: { r: 244, g: 114, b: 182 },
      G: { r: 16, g: 185, b: 129 },
      C: { r: 251, g: 146, b: 60 },
    };

    this.basePairs = this.generateBasePairs();
  }

  generateBasePairs() {
    const pairs = [];
    const pairings = [
      ["A", "T"],
      ["T", "A"],
      ["G", "C"],
      ["C", "G"],
    ];
    for (let i = 0; i < this.nodeCount; i++) {
      const pair = pairings[i % 4];
      pairs.push({ left: pair[0], right: pair[1] });
    }
    return pairs;
  }

  animate(timestamp) {
    const time = timestamp * 0.001;
    const rotation = time * 1.8;

    this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);

    const nodes1 = [];
    const nodes2 = [];
    const startY = this.cy - ((this.nodeCount - 1) * this.verticalSpacing) / 2;

    for (let i = 0; i < this.nodeCount; i++) {
      const y = startY + i * this.verticalSpacing;
      const angle = rotation + (i * Math.PI) / 4;

      const x1 = this.cx + Math.cos(angle) * this.helixRadius;
      const z1 = Math.sin(angle);

      const x2 = this.cx + Math.cos(angle + Math.PI) * this.helixRadius;
      const z2 = Math.sin(angle + Math.PI);

      const pair = this.basePairs[i];
      nodes1.push({ x: x1, y, z: z1, base: pair.left });
      nodes2.push({ x: x2, y, z: z2, base: pair.right });
    }

    for (let i = 0; i < this.nodeCount; i++) {
      const n1 = nodes1[i];
      const n2 = nodes2[i];
      const c1 = this.bases[n1.base];
      const c2 = this.bases[n2.base];

      const gradient = this.ctx.createLinearGradient(n1.x, n1.y, n2.x, n2.y);
      const op1 = 0.25 + ((n1.z + 1) / 2) * 0.5;
      const op2 = 0.25 + ((n2.z + 1) / 2) * 0.5;
      gradient.addColorStop(0, `rgba(${c1.r}, ${c1.g}, ${c1.b}, ${op1})`);
      gradient.addColorStop(
        0.5,
        `rgba(148, 163, 184, ${((op1 + op2) / 2) * 0.4})`
      );
      gradient.addColorStop(1, `rgba(${c2.r}, ${c2.g}, ${c2.b}, ${op2})`);

      this.ctx.strokeStyle = gradient;
      this.ctx.lineWidth = 1.5;
      this.ctx.beginPath();
      this.ctx.moveTo(n1.x, n1.y);
      this.ctx.lineTo(n2.x, n2.y);
      this.ctx.stroke();
    }

    const allNodes = [
      ...nodes1.map((n, i) => ({ ...n, idx: i })),
      ...nodes2.map((n, i) => ({ ...n, idx: i })),
    ];
    allNodes.sort((a, b) => a.z - b.z);

    for (const node of allNodes) {
      const depth = (node.z + 1) / 2;
      const scale = 0.4 + depth * 0.6;
      const opacity = 0.25 + depth * 0.75;
      const r = this.nodeRadius * scale;

      const color = this.bases[node.base];

      const glow = this.ctx.createRadialGradient(
        node.x,
        node.y,
        0,
        node.x,
        node.y,
        r * 2.5
      );
      glow.addColorStop(
        0,
        `rgba(${color.r}, ${color.g}, ${color.b}, ${opacity * 0.35})`
      );
      glow.addColorStop(1, "transparent");
      this.ctx.fillStyle = glow;
      this.ctx.beginPath();
      this.ctx.arc(node.x, node.y, r * 2.5, 0, Math.PI * 2);
      this.ctx.fill();

      const sphereGrad = this.ctx.createRadialGradient(
        node.x - r * 0.35,
        node.y - r * 0.35,
        0,
        node.x,
        node.y,
        r
      );
      sphereGrad.addColorStop(
        0,
        `rgba(${Math.min(255, color.r + 60)}, ${Math.min(255, color.g + 60)}, ${Math.min(255, color.b + 60)}, ${opacity})`
      );
      sphereGrad.addColorStop(
        0.6,
        `rgba(${color.r}, ${color.g}, ${color.b}, ${opacity})`
      );
      sphereGrad.addColorStop(
        1,
        `rgba(${Math.floor(color.r * 0.7)}, ${Math.floor(color.g * 0.7)}, ${Math.floor(color.b * 0.7)}, ${opacity})`
      );

      this.ctx.fillStyle = sphereGrad;
      this.ctx.beginPath();
      this.ctx.arc(node.x, node.y, r, 0, Math.PI * 2);
      this.ctx.fill();
    }

    this.animationId = requestAnimationFrame(ts => this.animate(ts));
  }

  start() {
    this.animate(performance.now());
  }

  stop() {
    if (this.animationId) {
      cancelAnimationFrame(this.animationId);
      this.animationId = null;
    }
  }
}

let loadingAnimation = null;

function showLoadingAnimation() {
  document.querySelector(".felt-login__sso").classList.add("is-hidden");
  document.querySelector(".felt-login__email-pane").classList.add("is-hidden");
  document.querySelector(".felt-login__loading").classList.remove("is-hidden");

  const canvas = document.getElementById("felt-loading-canvas");
  if (canvas) {
    loadingAnimation = new LoadingAnimation(canvas);
    loadingAnimation.start();
  }
}

function stopLoadingAnimation() {
  if (loadingAnimation) {
    loadingAnimation.stop();
    loadingAnimation = null;
  }
}

window.showLoadingAnimation = showLoadingAnimation;
window.stopLoadingAnimation = stopLoadingAnimation;

window.addEventListener(
  "load",
  () => {
    setupMarionetteEnvironment();
    listenFormEmailSubmission();
  },
  true
);
