const state = {
  items: [],
  page: 1,
  limit: 36,
  total: 0,
  hasMore: false,
  loading: false,
  q: "",
  tag: "",
  ext: "",
  tags: [],
  exts: [],
  selectMode: false,
  selected: new Set(),
  activeImage: null,
};

const $ = (id) => document.getElementById(id);

// --- Theme ---
function initTheme() {
  let saved = null;
  try {
    saved = localStorage.getItem("pics_theme");
  } catch {}
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const theme = saved || (prefersDark ? "dark" : "light");
  applyTheme(theme);
  $("themeToggleBtn").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem("pics_theme", next);
    } catch {}
    applyTheme(next);
  });
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  $("themeIcon").textContent = theme === "dark" ? "☀" : "☾";
}

// --- Toast & Clipboard ---
function toast(msg, isError = false) {
  const el = document.createElement("div");
  el.className = `toast${isError ? " error" : ""}`;
  el.textContent = msg;
  $("toastStack").appendChild(el);
  setTimeout(() => el.remove(), 2600);
}

async function copyText(text, label = "链接") {
  try {
    await navigator.clipboard.writeText(text);
    toast(`已复制${label}`);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    toast(`已复制${label}`);
  }
}

// --- Formatting ---
function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function formatDate(ts) {
  return new Date(ts).toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

const MAX_FILE_SIZE = 50 * 1024 * 1024;
const VIDEO_EXTS = new Set(["mp4", "mov", "webm", "mkv", "ogv", "avi", "3gp"]);

function isVideoItem(item) {
  if (!item) return false;
  if (item.kind === "video") return true;
  if (typeof item.mime_type === "string" && item.mime_type.startsWith("video/")) return true;
  return VIDEO_EXTS.has(String(item.ext || "").toLowerCase());
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// --- API ---
async function api(path, options = {}) {
  const res = await fetch(path, options);
  const contentType = res.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) {
    if (res.status === 401 || res.status === 403 || res.redirected) {
      throw new Error("登录状态已过期，请刷新页面重新通过 Cloudflare Access 验证");
    }
    throw new Error(`请求失败 (${res.status})`);
  }
  const data = await res.json();
  if (!res.ok || data.ok === false) {
    throw new Error(data.error || `请求失败 (${res.status})`);
  }
  return data;
}

// --- Data Loading ---
async function loadFilters() {
  try {
    const data = await api("/api/tags");
    state.tags = data.tags || [];
    state.exts = data.exts || [];
    renderFilters();
  } catch (err) {
    toast(err.message, true);
  }
}

async function loadImages(reset = true) {
  if (state.loading) return;
  state.loading = true;
  if (reset) {
    state.page = 1;
    state.items = [];
  }
  const params = new URLSearchParams({
    page: String(state.page),
    limit: String(state.limit),
  });
  if (state.q) params.set("q", state.q);
  if (state.tag) params.set("tag", state.tag);
  if (state.ext) params.set("ext", state.ext);

  try {
    const data = await api(`/api/images?${params.toString()}`);
    state.items = reset ? data.items : [...state.items, ...data.items];
    state.total = data.total;
    state.hasMore = data.hasMore;
    if (data.stats) {
      $("statsBadge").textContent = `${data.stats.totalCount} 项 · ${formatBytes(data.stats.totalBytes)}`;
    }
    renderGallery();
  } catch (err) {
    toast(err.message, true);
  } finally {
    state.loading = false;
  }
}

// --- Rendering ---
function renderFilters() {
  const extWrap = $("extFilters");
  const tagWrap = $("tagFilters");

  const extHtml = [
    `<button class="pill${!state.ext ? " active" : ""}" data-ext="">全部格式</button>`,
    ...state.exts.map(
      (e) =>
        `<button class="pill${state.ext === e.ext ? " active" : ""}" data-ext="${escapeHtml(e.ext)}">${escapeHtml(
          e.ext.toUpperCase()
        )}<span class="pill-count">${e.count}</span></button>`
    ),
  ].join("");
  extWrap.innerHTML = extHtml;

  if (state.tags.length > 0) {
    tagWrap.innerHTML = state.tags
      .map(
        (t) =>
          `<button class="pill${state.tag.toLowerCase() === t.name.toLowerCase() ? " active" : ""}" data-tag="${escapeHtml(
            t.name
          )}"># ${escapeHtml(t.name)}<span class="pill-count">${t.count}</span></button>`
      )
      .join("");
  } else {
    tagWrap.innerHTML = "";
  }
}

function renderGallery() {
  const grid = $("galleryGrid");
  const empty = $("emptyState");
  const loadMoreWrap = $("loadMoreWrap");

  if (state.items.length === 0) {
    grid.innerHTML = "";
    empty.classList.remove("hidden");
    loadMoreWrap.classList.add("hidden");
    updateBatchBar();
    return;
  }

  empty.classList.add("hidden");
  loadMoreWrap.classList.toggle("hidden", !state.hasMore);

  grid.innerHTML = state.items
    .map((img) => {
      const selected = state.selected.has(img.md5);
      const isVideo = isVideoItem(img);
      const dims = img.width && img.height ? `${img.width}×${img.height}` : img.ext.toUpperCase();
      const title = img.note || img.original_name || img.key;
      const tagsHtml = (img.tags || [])
        .slice(0, 3)
        .map((t) => `<span class="mini-tag">#${escapeHtml(t)}</span>`)
        .join("");
      const mediaEl = isVideo
        ? `<video src="${escapeHtml(img.url)}#t=0.1" muted playsinline preload="metadata"></video><span class="media-badge">▶ ${escapeHtml(img.ext.toUpperCase())}</span>`
        : `<img src="${escapeHtml(img.url)}" alt="${escapeHtml(title)}" loading="lazy" decoding="async" />`;
      return `
        <article class="card${selected ? " selected" : ""}" data-md5="${img.md5}">
          <div class="card-media" data-action="open">
            ${mediaEl}
            ${state.selectMode ? `<span class="card-check">${selected ? "✓" : ""}</span>` : ""}
            ${
              !state.selectMode
                ? `<div class="card-quick">
                    <button class="quick-btn" type="button" data-action="copy-url">URL</button>
                    <button class="quick-btn" type="button" data-action="copy-md">${isVideo ? "HTML" : "MD"}</button>
                  </div>`
                : ""
            }
          </div>
          <div class="card-body">
            <div class="card-title" title="${escapeHtml(title)}">${escapeHtml(title)}</div>
            <div class="card-meta">
              <span>${escapeHtml(dims)}</span>
              <span>${formatBytes(img.size)}</span>
            </div>
            ${tagsHtml ? `<div class="card-tags">${tagsHtml}</div>` : ""}
          </div>
        </article>`;
    })
    .join("");

  updateBatchBar();
}

function updateBatchBar() {
  $("selectModeBtn").classList.toggle("active", state.selectMode);
  $("batchBar").classList.toggle("hidden", !state.selectMode);
  $("batchCount").textContent = `已选 ${state.selected.size} 项`;
}

// --- Upload Flow ---
async function uploadFiles(fileList) {
  const all = Array.from(fileList || []).filter((f) => f && f.size > 0);
  if (!all.length) return;

  const files = [];
  for (const f of all) {
    if (f.size > MAX_FILE_SIZE) {
      toast(`${f.name || "文件"} 超过 50 MB 限制`, true);
    } else {
      files.push(f);
    }
  }
  if (!files.length) return;

  const resultsBox = $("uploadResults");
  resultsBox.classList.remove("hidden");

  const statusEl = document.createElement("div");
  statusEl.className = "upload-item";
  statusEl.innerHTML = `<div class="upload-item-info">正在上传 ${files.length} 个文件…</div>`;
  resultsBox.prepend(statusEl);

  const fd = new FormData();
  for (const f of files) {
    fd.append("files", f, f.name || `paste-${Date.now()}.png`);
  }
  const tags = $("uploadTagsInput").value.trim();
  const note = $("uploadNoteInput").value.trim();
  if (tags) fd.append("tags", tags);
  if (note) fd.append("note", note);

  try {
    const data = await api("/api/upload", { method: "POST", body: fd });
    statusEl.remove();

    for (const item of data.items || []) {
      const isVideo = isVideoItem(item);
      const thumbHtml = isVideo
        ? `<video class="upload-item-thumb" src="${escapeHtml(item.url)}#t=0.1" muted playsinline preload="metadata"></video>`
        : `<img class="upload-item-thumb" src="${escapeHtml(item.url)}" alt="" />`;
      const row = document.createElement("div");
      row.className = "upload-item";
      row.innerHTML = `
        ${thumbHtml}
        <div class="upload-item-info">
          <div class="upload-item-url">${escapeHtml(item.url)}</div>
          <div class="upload-item-sub">
            <span>${formatBytes(item.size)}</span>
            ${item.width && item.height ? `<span>${item.width}×${item.height}</span>` : ""}
            ${isVideo ? `<span class="badge-video">${escapeHtml(item.ext.toUpperCase())} 视频</span>` : ""}
            ${item.duplicated ? `<span class="badge-dup">MD5 去重秒传</span>` : ""}
          </div>
        </div>
        <div class="upload-item-actions">
          <button class="btn btn-primary btn-sm" type="button">URL</button>
          <button class="btn btn-ghost btn-sm" type="button">${isVideo ? "HTML" : "MD"}</button>
        </div>
      `;
      const [urlBtn, altBtn] = row.querySelectorAll("button");
      urlBtn.addEventListener("click", () => copyText(item.url, "直链"));
      altBtn.addEventListener("click", () =>
        copyText(isVideo ? item.formats.html : item.formats.markdown, isVideo ? "HTML" : "Markdown")
      );
      resultsBox.prepend(row);
    }

    if (data.errors?.length) {
      for (const e of data.errors) {
        toast(`${e.name}: ${e.error}`, true);
      }
    }

    if (data.items?.length === 1) {
      await copyText(data.items[0].url, data.items[0].duplicated ? "直链（已存在去重）" : "直链");
    } else if (data.items?.length > 1) {
      toast(`已上传 ${data.items.length} 个文件`);
    }

    await Promise.all([loadImages(true), loadFilters()]);
  } catch (err) {
    statusEl.remove();
    toast(err.message, true);
  }
}

// --- Detail Modal ---
function openDetail(img) {
  state.activeImage = img;
  const isVideo = isVideoItem(img);
  $("detailTitle").textContent = img.original_name || img.key;
  const imgEl = $("detailImg");
  const vidEl = $("detailVideo");
  if (isVideo) {
    imgEl.classList.add("hidden");
    imgEl.removeAttribute("src");
    vidEl.src = img.url;
    vidEl.classList.remove("hidden");
  } else {
    vidEl.pause();
    vidEl.removeAttribute("src");
    vidEl.load();
    vidEl.classList.add("hidden");
    imgEl.src = img.url;
    imgEl.classList.remove("hidden");
  }
  $("detailOpenLink").href = img.url;
  $("detailUrlInput").value = img.url;
  $("detailTagsInput").value = (img.tags || []).join(", ");
  $("detailNoteInput").value = img.note || "";

  $("detailMeta").innerHTML = `
    <dt>MD5</dt><dd>${img.md5}</dd>
    <dt>对象键</dt><dd>${escapeHtml(img.key)}</dd>
    <dt>格式 / 体积</dt><dd>${escapeHtml(img.ext.toUpperCase())} · ${formatBytes(img.size)}</dd>
    <dt>分辨率</dt><dd>${img.width && img.height ? `${img.width} × ${img.height}` : "—"}</dd>
    <dt>上传时间</dt><dd>${formatDate(img.created_at)}</dd>
  `;

  $("detailModal").classList.remove("hidden");
}

function closeModal(id) {
  $(id).classList.add("hidden");
  if (id === "detailModal") {
    const vidEl = $("detailVideo");
    if (vidEl) {
      vidEl.pause();
      vidEl.removeAttribute("src");
      vidEl.load();
    }
    state.activeImage = null;
  }
}

// --- Events ---
function bindEvents() {
  const dropZone = $("dropZone");
  const fileInput = $("fileInput");

  dropZone.addEventListener("click", (e) => {
    if (e.target.closest("#uploadMetaRow")) return;
    fileInput.click();
  });

  dropZone.addEventListener("keydown", (e) => {
    if ((e.key === "Enter" || e.key === " ") && !e.target.closest("#uploadMetaRow")) {
      e.preventDefault();
      fileInput.click();
    }
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files?.length) {
      uploadFiles(fileInput.files);
      fileInput.value = "";
    }
  });

  ["dragenter", "dragover"].forEach((ev) =>
    dropZone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropZone.classList.add("dragging");
    })
  );
  ["dragleave", "drop"].forEach((ev) =>
    dropZone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropZone.classList.remove("dragging");
    })
  );
  dropZone.addEventListener("drop", (e) => {
    if (e.dataTransfer?.files?.length) uploadFiles(e.dataTransfer.files);
  });

  // Global Cmd+V / Ctrl+V paste upload
  window.addEventListener("paste", (e) => {
    const active = document.activeElement;
    if (active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA")) {
      const items = Array.from(e.clipboardData?.items || []);
      const hasMedia = items.some((i) => i.type.startsWith("image/") || i.type.startsWith("video/"));
      if (!hasMedia) return;
    }
    const mediaFiles = [];
    for (const item of e.clipboardData?.items || []) {
      if (item.kind === "file" && (item.type.startsWith("image/") || item.type.startsWith("video/"))) {
        const f = item.getAsFile();
        if (f) mediaFiles.push(f);
      }
    }
    if (mediaFiles.length > 0) {
      e.preventDefault();
      uploadFiles(mediaFiles);
    }
  });

  // Search debounce
  let searchTimer = null;
  $("searchInput").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.q = e.target.value.trim();
      loadImages(true);
    }, 240);
  });

  // Filters
  $("extFilters").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-ext]");
    if (!btn) return;
    state.ext = btn.dataset.ext;
    renderFilters();
    loadImages(true);
  });

  $("tagFilters").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-tag]");
    if (!btn) return;
    const clicked = btn.dataset.tag;
    state.tag = state.tag.toLowerCase() === clicked.toLowerCase() ? "" : clicked;
    renderFilters();
    loadImages(true);
  });

  $("refreshBtn").addEventListener("click", () => Promise.all([loadImages(true), loadFilters()]));

  $("loadMoreBtn").addEventListener("click", () => {
    if (!state.hasMore || state.loading) return;
    state.page += 1;
    loadImages(false);
  });

  // Gallery click delegation
  $("galleryGrid").addEventListener("click", (e) => {
    const card = e.target.closest(".card");
    if (!card) return;
    const img = state.items.find((i) => i.md5 === card.dataset.md5);
    if (!img) return;

    const actionEl = e.target.closest("[data-action]");
    const action = actionEl?.dataset.action;

    if (action === "copy-url") {
      e.stopPropagation();
      copyText(img.url, "直链");
      return;
    }
    if (action === "copy-md") {
      e.stopPropagation();
      const isVideo = isVideoItem(img);
      copyText(isVideo ? img.formats.html : img.formats.markdown, isVideo ? "HTML" : "Markdown");
      return;
    }

    if (state.selectMode) {
      if (state.selected.has(img.md5)) state.selected.delete(img.md5);
      else state.selected.add(img.md5);
      renderGallery();
    } else {
      openDetail(img);
    }
  });

  // Batch controls
  $("selectModeBtn").addEventListener("click", () => {
    state.selectMode = !state.selectMode;
    if (!state.selectMode) state.selected.clear();
    renderGallery();
  });

  $("batchCancelBtn").addEventListener("click", () => {
    state.selectMode = false;
    state.selected.clear();
    renderGallery();
  });

  $("batchSelectAllBtn").addEventListener("click", () => {
    if (state.selected.size === state.items.length) {
      state.selected.clear();
    } else {
      state.items.forEach((i) => state.selected.add(i.md5));
    }
    renderGallery();
  });

  $("batchCopyUrlBtn").addEventListener("click", () => {
    const urls = state.items.filter((i) => state.selected.has(i.md5)).map((i) => i.url);
    if (!urls.length) return toast("请先选择图片", true);
    copyText(urls.join("\n"), ` ${urls.length} 条直链`);
  });

  $("batchCopyMdBtn").addEventListener("click", () => {
    const mds = state.items.filter((i) => state.selected.has(i.md5)).map((i) => i.formats.markdown);
    if (!mds.length) return toast("请先选择图片", true);
    copyText(mds.join("\n"), ` ${mds.length} 条 Markdown`);
  });

  $("batchDeleteBtn").addEventListener("click", async () => {
    const md5s = Array.from(state.selected);
    if (!md5s.length) return toast("请先选择图片", true);
    if (!confirm(`确定永久删除选中的 ${md5s.length} 张原图吗？删除后直链将失效。`)) return;
    try {
      await api("/api/images/batch-delete", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ md5s }),
      });
      state.selected.clear();
      toast(`已删除 ${md5s.length} 张图片`);
      await Promise.all([loadImages(true), loadFilters()]);
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Detail modal actions
  $("detailModal").addEventListener("click", (e) => {
    const fmt = e.target.closest("[data-copy-format]")?.dataset.copyFormat;
    if (fmt && state.activeImage) {
      copyText(state.activeImage.formats[fmt], fmt.toUpperCase());
    }
  });

  $("detailForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeImage) return;
    const md5 = state.activeImage.md5;
    const btn = $("detailSaveBtn");
    btn.disabled = true;
    try {
      const data = await api(`/api/images/${md5}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tags: $("detailTagsInput").value,
          note: $("detailNoteInput").value,
        }),
      });
      state.activeImage = data.image;
      const idx = state.items.findIndex((i) => i.md5 === md5);
      if (idx >= 0) state.items[idx] = data.image;
      renderGallery();
      await loadFilters();
      toast("已保存修改");
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  $("detailDeleteBtn").addEventListener("click", async () => {
    if (!state.activeImage) return;
    const img = state.activeImage;
    if (!confirm(`确定永久删除 ${img.key} 吗？`)) return;
    try {
      await api(`/api/images/${img.md5}`, { method: "DELETE" });
      closeModal("detailModal");
      toast("已删除图片");
      await Promise.all([loadImages(true), loadFilters()]);
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Modals open / close
  $("clientGuideBtn").addEventListener("click", () => $("guideModal").classList.remove("hidden"));

  document.querySelectorAll("[data-close-modal]").forEach((el) => {
    el.addEventListener("click", () => closeModal(el.dataset.closeModal));
  });

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeModal("detailModal");
      closeModal("guideModal");
    }
  });
}

async function loadSiteInfo() {
  const host = window.location.host || "pics.example.com";
  const uploadUrl = `${window.location.origin}/api/upload`;
  document.title = `${host} — 图床`;
  $("brandName").textContent = host;
  $("guideEndpoint").textContent = `POST ${uploadUrl}`;
  $("guidePicgo").textContent = [
    `API地址:     ${uploadUrl}`,
    `POST参数名:  file`,
    `JSON路径:    url`,
    `自定义请求头: {"Authorization": "Bearer YOUR_API_TOKEN"}`,
  ].join("\n");
  $("guideUpic").textContent = [
    `API URL:    ${uploadUrl}`,
    `Method:     POST`,
    `File Field: file`,
    `Header:     Authorization = Bearer YOUR_API_TOKEN`,
    `URL Path:   ["url"]`,
  ].join("\n");
  $("guideCurl").textContent = [
    `curl -X POST "${uploadUrl}" \\`,
    `  -H "Authorization: Bearer YOUR_API_TOKEN" \\`,
    `  -F "file=@./photo.png" \\`,
    `  -F "tags=博客,截图"`,
  ].join("\n");

  try {
    const me = await api("/api/me");
    if (me.cdnBaseUrl) {
      const cdnHost = me.cdnBaseUrl.replace(/^https?:\/\//, "").replace(/\/+$/, "");
      const cdnLink = $("cdnLink");
      cdnLink.href = me.cdnBaseUrl;
      cdnLink.textContent = cdnHost;
      $("urlPatternHint").textContent = `${cdnHost}/md5.ext`;
      $("emptyPatternHint").textContent = `${cdnHost}/md5.ext`;
    }
  } catch {}
}

initTheme();
bindEvents();
Promise.all([loadSiteInfo(), loadImages(true), loadFilters()]);
