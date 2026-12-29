const csrf = document.querySelector('meta[name="csrf-token"]').content

// The prepared plan is rendered by LiveView. Copying and downloading stay
// in this browser, with no network request or privileged socket.
const OperatorPlan = {
  mounted() {
    this.handle = async event => {
      const button = event.target.closest("button[data-copy],button[data-save-plan]")
      if (!button) return
      const message = this.el.querySelector(".plan-clipboard")
      const id = button.dataset.copy || "policy-json"
      const source = this.el.querySelector("#" + id)
      if (!source || !message) return
      try {
        if (button.hasAttribute("data-save-plan")) {
          const blob = new Blob([source.textContent], {type: "application/json"})
          const link = document.createElement("a")
          link.href = URL.createObjectURL(blob)
          link.download = id === "bundle-json" ? "bundle.json" : "policy.json"
          link.click()
          setTimeout(() => URL.revokeObjectURL(link.href), 10000)
          message.textContent = "Download requested."
        } else {
          await navigator.clipboard.writeText(source.textContent)
          message.textContent = "Copied to clipboard."
        }
      } catch {
        window.getSelection().selectAllChildren(source)
        message.textContent = "Use your browser to copy the selected text."
      }
      clearTimeout(this.timer)
      this.timer = setTimeout(() => { message.textContent = "" }, 3000)
    }
    this.el.addEventListener("click", this.handle)
  },
  updated() {
    // On narrow screens the review sits below the form. Bring a newly
    // generated result into view without disturbing periodic refreshes.
    const review = this.el.querySelector("#bundle-preflight, #repair-review") || this.el.querySelector("#trial-command, #policy-json, #service-review, #policy-preview, #bundle-json")
    if (review && review !== this.review && review.getBoundingClientRect().bottom > window.innerHeight) {
      review.scrollIntoView({block: "center"})
    }
    this.review = review
  },
  destroyed() {
    this.el.removeEventListener("click", this.handle)
    clearTimeout(this.timer)
  }
}

// Advisory only. The server's monotonic deadline and the watchdog still
// enforce expiry if this tab sleeps, disconnects or loses its ticket.
const TrialClock = {
  mounted() {
    const deadline = performance.now() + Number(this.el.dataset.remaining)
    const tick = () => {
      const seconds = Math.ceil((deadline - performance.now()) / 1000)
      this.el.textContent = seconds > 0 ? `About ${seconds}s to rollback` : "Check gateway state"
      if (seconds <= 0) clearInterval(this.timer)
    }
    this.timer = setInterval(tick, 500)
    tick()
  },
  destroyed() { clearInterval(this.timer) }
}

const socket = new LiveView.LiveSocket("/live", Phoenix.Socket, {
  params: {_csrf_token: csrf}, hooks: {OperatorPlan, TrialClock}
})
socket.connect()
