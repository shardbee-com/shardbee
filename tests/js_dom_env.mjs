// Shared minimal DOM & storage shim for Node unit tests of donate.js and claim.js.

export function makeMemoryStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

export function createDomEnv({ provider = null } = {}) {
  function makeNode(tag) {
    const t = String(tag || "div").toUpperCase();
    const listeners = new Map();
    const attrs = new Map();
    const classes = new Set();
    let _value = "";
    const node = {
      tagName: t,
      nodeType: 1,
      children: [],
      parentNode: null,
      disabled: false,
      checked: false,
      open: false,
      _text: "",
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(val) {
        classes.clear();
        for (const c of String(val || "").split(/\s+/)) if (c) classes.add(c);
        attrs.set("class", this.className);
      },
      classList: {
        add(...cs) {
          for (const c of cs) if (c) classes.add(c);
          attrs.set("class", Array.from(classes).join(" "));
        },
        remove(...cs) {
          for (const c of cs) classes.delete(c);
          attrs.set("class", Array.from(classes).join(" "));
        },
        contains(c) {
          return classes.has(c);
        },
      },
      get textContent() {
        if (this.children.length === 0) return this._text;
        return this._text + this.children.map((c) => c.textContent).join("");
      },
      set textContent(val) {
        this._text = String(val);
        this.children = [];
      },
      get value() {
        return _value;
      },
      set value(v) {
        _value = String(v);
        attrs.set("value", _value);
      },
      setAttribute(k, v) {
        const s = String(v);
        attrs.set(k, s);
        if (k === "class") this.className = s;
        else if (k === "value") _value = s;
        else if (k === "id") this.id = s;
        else if (k === "disabled") this.disabled = true;
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      removeAttribute(k) {
        attrs.delete(k);
        if (k === "disabled") this.disabled = false;
      },
      append(...items) {
        for (const item of items) {
          // Real Element.append converts null/undefined to string text nodes ("null"/"undefined")
          const child =
            item && typeof item === "object"
              ? item
              : { nodeType: 3, textContent: String(item), children: [], parentNode: null };
          child.parentNode = this;
          this.children.push(child);
          if (this.tagName === "SELECT" && child.tagName === "OPTION" && _value === "") {
            _value = child.value;
          }
        }
      },
      remove() {
        if (this.parentNode) {
          const i = this.parentNode.children.indexOf(this);
          if (i >= 0) this.parentNode.children.splice(i, 1);
          this.parentNode = null;
        }
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      async dispatch(type, ev = {}) {
        const fns = listeners.get(type) || [];
        for (const fn of fns) await fn({ target: this, ...ev });
      },
      click() {
        return this.dispatch("click");
      },
    };
    return node;
  }

  function findAll(root, pred, out = []) {
    if (!root || typeof root !== "object") return out;
    if (root.nodeType === 1 && pred(root)) out.push(root);
    for (const ch of root.children || []) findAll(ch, pred, out);
    return out;
  }

  const body = makeNode("body");
  const doc = {
    body,
    createElement: makeNode,
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t), children: [], parentNode: null }),
  };
  const win = {
    ethereum: provider,
    localStorage: makeMemoryStorage(),
    addEventListener() {},
    removeEventListener() {},
    dispatchEvent() {},
  };
  return { doc, win, body, makeNode, findAll };
}
