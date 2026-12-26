import {
  defaults,
  type Investigation,
  investigationSearch,
  readInvestigation,
} from "./investigation";
import { useGovernorStore as store } from "./useGovernorStore";

function relativeTop(el: Element) {
  const panel = el.closest("[data-scroll]");
  return el.getBoundingClientRect().top - (panel?.getBoundingClientRect().top ?? 0);
}

function capturePosition() {
  const panels = new Map<string, number>();
  for (const el of document.querySelectorAll<HTMLElement>("[data-scroll]")) {
    panels.set(el.dataset.scroll!, el.scrollTop);
  }
  const focus = document.activeElement;
  const anchor = focus instanceof HTMLElement ? focus.dataset.return : undefined;
  return { y: window.scrollY, panels, anchor, top: focus && relativeTop(focus) };
}

type Position = ReturnType<typeof capturePosition>;

function restorePosition(position?: Position) {
  if (!position) {
    window.scrollTo(0, 0);
    return;
  }
  // Lazy Topology and refetched panels may arrive after React commits the page.
  const controller = new AbortController();
  const stop = () => controller.abort();
  const { signal } = controller;
  for (const type of ["wheel", "touchstart", "pointerdown", "keydown"])
    window.addEventListener(type, stop, { signal, capture: true });
  const restore = () => {
    if (signal.aborted) return;
    window.scrollTo(0, position.y);
    let ready = Math.abs(window.scrollY - position.y) < 2;
    for (const [key, offset] of position.panels) {
      const panel = document.querySelector<HTMLElement>(`[data-scroll="${CSS.escape(key)}"]`);
      if (panel) panel.scrollTop = offset;
      if (offset && (!panel || Math.abs(panel.scrollTop - offset) > 1)) ready = false;
    }
    if (position.anchor) {
      const source = document.querySelector<HTMLElement>(
        `[data-return="${CSS.escape(position.anchor)}"]`,
      );
      if (!source) return;
      source.focus({ preventScroll: true });
      if (position.top !== null) {
        const delta = relativeTop(source) - position.top;
        const panel = source.closest<HTMLElement>("[data-scroll]");
        if (panel) panel.scrollTop += delta;
        else window.scrollBy(0, delta);
      }
    }
    if (ready) stop();
  };
  const observer = new MutationObserver(restore);
  const frame = requestAnimationFrame(() => {
    observer.observe(document.body, { subtree: true, childList: true });
    restore();
  });
  const timeout = window.setTimeout(stop, 5000);
  signal.addEventListener("abort", () => {
    cancelAnimationFrame(frame);
    observer.disconnect();
    clearTimeout(timeout);
  });
  return stop;
}

const generationKey = "governor.investigationGeneration";

function newId() {
  return crypto.getRandomValues(new Uint32Array(4)).join("-");
}

function investigationGeneration(rotate = false): string {
  // A recipient gets the URL alone. Only entries in this tab carry a generation.
  try {
    const saved = sessionStorage.getItem(generationKey);
    if (saved && !rotate) return saved;
    const generation = newId();
    sessionStorage.setItem(generationKey, generation);
    return generation;
  } catch {
    // With storage disabled the active entry still survives a reload.
    return (!rotate && history.state?.generation) || newId();
  }
}

interface Entry {
  id: string;
  generation: string;
  listId?: string;
  position?: Position;
}

export function installHistory() {
  const fields = Object.keys(defaults) as (keyof Investigation)[];
  const original = history.scrollRestoration;
  history.scrollRestoration = "manual";
  const positions = new Map<string, Position>();
  let generation = investigationGeneration();
  let restoring = false;
  let returning: "close" | "catchup" | null = null;
  let cancelRestore: (() => void) | undefined;

  function readEntry(saved: Entry | null) {
    const route = readInvestigation(location.search);
    const valid = saved?.generation === generation;
    // A server switch or a restored ledger can reuse any of the old IDs.
    const retired = saved?.generation != null && !valid;
    restoring = true;
    store.setState({
      ...(retired ? { ...defaults, activeTab: route.activeTab } : route),
      pendingOverviewScrollTarget: null,
      connectionModalOpen: false,
    });
    restoring = false;
    const entry: Entry = valid ? saved : { id: newId(), generation };
    const search = investigationSearch(store.getState());
    history.replaceState(entry, "", search);
    return { entry, search };
  }

  let { entry, search } = readEntry(history.state);
  const initial = store.getState();
  const firstOpen = initial.overview.expanded[0];
  if (initial.activeTab === "overview" && firstOpen) {
    // A shared link has no departure position. Wait for its first requested
    // toggle, unless the operator has already started navigating.
    cancelRestore = restorePosition(
      entry.position ?? {
        y: 0,
        panels: new Map(),
        anchor: `expand-${firstOpen}`,
        top: window.innerHeight / 3,
      },
    );
  }
  const unsubscribe = store.subscribe((state, previous) => {
    if (restoring) return;
    if (
      state.connectionEpoch !== previous.connectionEpoch &&
      (state.adminBaseUrl !== previous.adminBaseUrl ||
        state.recentStreamFeed[0]?.message.type === "resync_required")
    ) {
      generation = investigationGeneration(true);
      entry = { id: newId(), generation };
      returning = null;
      positions.clear();
      cancelRestore?.();
      search = investigationSearch(state);
      history.replaceState(entry, "", search);
      return;
    }
    // history.back() is asynchronous. Keep the current list settings until
    // its entry arrives, including a freeze applied while inspecting the row.
    if (returning) return;
    const visit =
      state.activeTab !== previous.activeTab || state.ledgerVisit !== previous.ledgerVisit;
    const fromList =
      !visit &&
      state.activeTab === "ledger" &&
      previous.selectedEventSeq === null &&
      state.selectedEventSeq !== null;
    if (!visit && !fromList && fields.every((key) => state[key] === previous[key])) return;
    const url = investigationSearch(state);
    if (url === search) return;
    const catchUp = previous.frozenHead !== null && state.frozenHead === null;
    if (
      !visit &&
      entry.listId &&
      state.selectedEventSeq === null &&
      (catchUp || state.ledgerFilters === previous.ledgerFilters)
    ) {
      returning = catchUp ? "catchup" : "close";
      positions.set(entry.id, capturePosition());
      history.back();
      return;
    }
    if (visit || fromList) {
      cancelRestore?.();
      history.replaceState({ ...entry, position: capturePosition() }, "", search);
      positions.delete(entry.id);
      entry = { id: newId(), generation, listId: fromList ? entry.id : undefined };
      history.pushState(entry, "", url);
      if (state.activeTab !== previous.activeTab) window.scrollTo(0, 0);
    } else {
      if (state.selectedEventSeq === null) entry = { id: entry.id, generation };
      history.replaceState(entry, "", url);
    }
    search = url;
  });

  function onPop(event: PopStateEvent) {
    cancelRestore?.();
    const action = returning;
    returning = null;
    if (action && event.state?.id === entry.listId && event.state.generation === generation) {
      entry = { id: event.state.id, generation };
      search = investigationSearch(store.getState());
      history.replaceState(entry, "", search);
      if (action === "close") cancelRestore = restorePosition(event.state.position);
      return;
    }
    positions.set(entry.id, capturePosition());
    ({ entry, search } = readEntry(event.state));
    cancelRestore = restorePosition(positions.get(entry.id) ?? entry.position);
  }
  window.addEventListener("popstate", onPop);
  return () => {
    cancelRestore?.();
    unsubscribe();
    history.scrollRestoration = original;
    window.removeEventListener("popstate", onPop);
  };
}
