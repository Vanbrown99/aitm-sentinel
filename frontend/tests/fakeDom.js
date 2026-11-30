// A tiny in-memory DOM, just enough for the dashboard's rendering code. Not a browser: it exists so Node tests can
// run the real page code and inspect the result.
class FakeNode {
  constructor(name) {
    this.nodeName = name;
    this.children = [];
    this.parent = null;
  }
  get firstChild() {
    return this.children[0] ?? null;
  }
  appendChild(child) {
    child.parent = this;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    this.children = this.children.filter((c) => c !== child);
    child.parent = null;
    return child;
  }
}

export class FakeText extends FakeNode {
  constructor(text) {
    super("#text");
    this.data = text;
  }
  get textContent() {
    return this.data;
  }
}

export class FakeElement extends FakeNode {
  constructor(tag, ns = null) {
    super(tag.toUpperCase());
    this.tag = tag;
    this.namespace = ns;
    this.attributes = {};
    this.listeners = {};
    this.dataset = {};
    this.className = "";
    this.value = "";
    this.files = [];
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  getAttribute(name) {
    return this.attributes[name] ?? null;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  addEventListener(type, fn) {
    (this.listeners[type] ??= []).push(fn);
  }
  dispatch(type, extra = {}) {
    (this.listeners[type] ?? []).forEach((fn) => fn({ type, target: this, preventDefault() {}, key: "Enter", ...extra }));
  }
  get textContent() {
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(value) {
    this.children = [new FakeText(String(value))];
    this.children[0].parent = this;
  }
  focus() {}
  remove() {
    this.parent?.removeChild(this);
  }
  click() {
    this.dispatch("click");
  }
  *walk() {
    yield this;
    for (const child of this.children) if (child instanceof FakeElement) yield* child.walk();
  }
  querySelectorAll(selector) {
    const cls = selector.startsWith(".") ? selector.slice(1) : null;
    return [...this.walk()].filter((el) => el !== this && cls && el.className.split(/\s+/).includes(cls));
  }
  find(predicate) {
    return [...this.walk()].find(predicate);
  }
  findAll(predicate) {
    return [...this.walk()].filter(predicate);
  }
}

export function createFakeDocument() {
  const doc = {
    createElement: (tag) => new FakeElement(tag),
    createElementNS: (ns, tag) => new FakeElement(tag, ns),
    createTextNode: (text) => new FakeText(text),
    body: new FakeElement("body"),
    getElementById: () => null,
  };
  return doc;
}
