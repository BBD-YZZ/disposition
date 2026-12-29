"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  CheckCircle2Icon,
  EyeIcon,
  FileTextIcon,
  LibraryIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  Settings2Icon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Deck, DeckCell, DeckGrid, PageHeader, Signal } from "@/components/instrument";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  KnowledgeDocument,
  KnowledgeDocumentDetail,
  KnowledgeEmbedSettings,
  KnowledgeOverview,
  KnowledgeSearchResponse,
} from "@/lib/types";

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function fmtKnowledgeTime(ts?: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function parseTags(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of text.split(/[,，\n]+/)) {
    const t = raw.trim();
    if (!t || seen.has(t)) continue;
    seen.add(t);
    out.push(t);
    if (out.length >= 20) break;
  }
  return out;
}

function modeLabel(mode: string): string {
  if (mode === "hybrid") return "混合检索（关键词 + 向量）";
  return "关键词检索（BM25 风格）";
}

// ── 新建 / 编辑文档弹窗（居中） ─────────────────────────────────────────────
function DocEditorDialog({
  open,
  doc,
  categories,
  onOpenChange,
  onSaved,
}: {
  open: boolean;
  doc: KnowledgeDocument | null;
  categories: string[];
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const [title, setTitle] = React.useState("");
  const [category, setCategory] = React.useState("");
  const [tagsText, setTagsText] = React.useState("");
  const [content, setContent] = React.useState("");
  const [enabled, setEnabled] = React.useState(true);
  const [loading, setLoading] = React.useState(false);
  const [loadError, setLoadError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setBusy(false);
    setLoadError("");
    if (!doc) {
      setTitle("");
      setCategory("");
      setTagsText("");
      setContent("");
      setEnabled(true);
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    api
      .knowledgeDocument(doc.id)
      .then((detail) => {
        if (!alive) return;
        setTitle(detail.document.title || "");
        setCategory(detail.document.category || "");
        setTagsText((detail.document.tags || []).join(", "));
        setContent(detail.document.content || "");
        setEnabled(detail.document.enabled);
      })
      .catch((e) => {
        if (alive) setLoadError("加载文档失败：" + errText(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, doc]);

  async function onPickFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      toast.error("文件超过 2MB，请拆分后分别上传");
      return;
    }
    try {
      const text = await file.text();
      if (!text.trim()) {
        toast.error("文件内容为空");
        return;
      }
      if ([...text].length > 300000) {
        toast.error("正文超过 30 万字上限，请拆分后分别上传");
        return;
      }
      setContent(text);
      if (!title.trim()) setTitle(file.name.replace(/\.[^.]+$/, ""));
      toast.success(`已读入 ${file.name}（${[...text].length} 字）`);
    } catch (err) {
      toast.error("读取文件失败：" + errText(err));
    }
  }

  async function save() {
    if (busy || loading) return;
    if (!title.trim()) {
      toast.error("请填写文档标题");
      return;
    }
    if (!content.trim()) {
      toast.error("请填写文档正文");
      return;
    }
    setBusy(true);
    try {
      const payload = {
        title: title.trim(),
        category: category.trim(),
        tags: parseTags(tagsText),
        content,
        enabled,
      };
      const r = doc
        ? await api.updateKnowledgeDocument(doc.id, payload)
        : await api.createKnowledgeDocument(payload);
      if (r.embed_error) {
        toast.warning(
          `已保存「${r.document.title}」（${r.document.chunk_count} 块），但向量化失败，当前按关键词检索：${r.embed_error}`,
        );
      } else {
        toast.success(
          `已保存「${r.document.title}」：${r.document.chunk_count} 个分块${r.document.embed_model ? `，已用 ${r.document.embed_model} 向量化` : ""}`,
        );
      }
      onSaved();
      onOpenChange(false);
    } catch (e) {
      toast.error("保存失败：" + errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>{doc ? `编辑文档 · ${doc.title}` : "新建知识文档"}</DialogTitle>
          <DialogDescription>
            保存时按 Markdown 标题与段落自动分块（每块约 600 字、重叠 100 字）；配置了向量模型会同时生成向量。
            支持直接粘贴或读入 .md / .txt / .json 等文本文件，单篇最多 30 万字。
          </DialogDescription>
        </DialogHeader>

        <div className="max-h-[66vh] space-y-3 overflow-y-auto pr-1 py-1">
          {loadError && (
            <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">
              {loadError}
            </div>
          )}
          {loading ? (
            <p className="py-8 text-center text-[13px] text-muted-foreground">正在加载文档内容…</p>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="grid gap-1.5 sm:col-span-2">
                  <Label htmlFor="kb-title">标题</Label>
                  <Input
                    id="kb-title"
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="如：SQL 注入检测手册 / Log4j JNDI 利用笔记"
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="kb-category">分类（可选）</Label>
                  <Input
                    id="kb-category"
                    list="kb-category-options"
                    value={category}
                    onChange={(e) => setCategory(e.target.value)}
                    placeholder="如：漏洞原理 / 绕过技巧 / 加固建议"
                  />
                  <datalist id="kb-category-options">
                    {categories.map((c) => (
                      <option key={c} value={c} />
                    ))}
                  </datalist>
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="kb-tags">标签（可选，逗号分隔）</Label>
                  <Input
                    id="kb-tags"
                    value={tagsText}
                    onChange={(e) => setTagsText(e.target.value)}
                    placeholder="如：sql, 盲注, mysql"
                  />
                </div>
              </div>

              <div className="grid gap-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Label htmlFor="kb-content">正文（支持 Markdown）</Label>
                  <div className="flex items-center gap-1.5">
                    <input
                      ref={fileRef}
                      type="file"
                      accept=".md,.markdown,.txt,.json,.log,.csv,.yaml,.yml"
                      className="hidden"
                      onChange={(e) => void onPickFile(e)}
                    />
                    <Button size="sm" variant="outline" onClick={() => fileRef.current?.click()}>
                      <UploadIcon className="size-3.5" />
                      读入文件
                    </Button>
                  </div>
                </div>
                <Textarea
                  id="kb-content"
                  rows={14}
                  className="min-h-[260px] font-mono text-[12.5px] leading-relaxed"
                  value={content}
                  onChange={(e) => setContent(e.target.value)}
                  placeholder={"# SQL 注入\n\n## 布尔盲注\n\n通过页面真假差异逐位判断数据库内容……"}
                />
                <div className="flex items-center justify-between text-[11.5px] text-muted-foreground">
                  <span>{[...content].length} 字</span>
                  <span>Markdown 标题会作为分块的小节名，检索时参与加权</span>
                </div>
              </div>

              <div className="flex items-center justify-between rounded border border-border/60 px-3 py-2">
                <div>
                  <div className="text-[12.5px] font-medium">参与检索</div>
                  <div className="text-[11.5px] text-muted-foreground">停用后该文档不会出现在检索结果与自动注入中</div>
                </div>
                <Switch aria-label="文档是否参与检索" checked={enabled} onCheckedChange={setEnabled} />
              </div>
            </>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={() => void save()} disabled={busy || loading || !!loadError}>
            <CheckCircle2Icon className="size-3.5" />
            {busy ? "保存并建索引中…" : "保存并建立索引"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ── 文档详情（正文 + 分块） ────────────────────────────────────────────────
function DocDetailDialog({
  docId,
  open,
  onOpenChange,
}: {
  docId: number | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [detail, setDetail] = React.useState<KnowledgeDocumentDetail | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!open || !docId) {
      setDetail(null);
      return;
    }
    let alive = true;
    setLoading(true);
    setError("");
    api
      .knowledgeDocument(docId)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch((e) => {
        if (alive) setError("加载文档详情失败：" + errText(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, docId]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>文档详情{detail ? ` · ${detail.document.title}` : ""}</DialogTitle>
          <DialogDescription>
            查看原文与切分后的知识块；检索命中的是分块，每块会带上所属标题供模型理解上下文。
          </DialogDescription>
        </DialogHeader>

        {error && (
          <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">
            {error}
          </div>
        )}

        <div className="max-h-[66vh] space-y-4 overflow-y-auto pr-1">
          {loading && <p className="py-8 text-center text-[13px] text-muted-foreground">加载中…</p>}
          {detail && (
            <>
              <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted-foreground">
                <span className="font-mono">#{detail.document.id}</span>
                {detail.document.category && (
                  <span className="rounded bg-foreground/[0.06] px-1.5 text-[11px]">{detail.document.category}</span>
                )}
                <span>{detail.document.char_count} 字</span>
                <span>{detail.chunks.length} 个分块</span>
                <span>{detail.document.embed_model ? `向量模型 ${detail.document.embed_model}` : "未向量化"}</span>
                <span>更新 {fmtKnowledgeTime(detail.document.updated_at)}</span>
              </div>

              <div>
                <div className="mb-1.5 text-[12px] font-medium text-muted-foreground">知识分块</div>
                <div className="space-y-2">
                  {detail.chunks.map((c) => (
                    <div key={c.id} className="rounded border border-border/60 px-3 py-2">
                      <div className="flex flex-wrap items-center gap-2 text-[12px]">
                        <span className="font-mono text-muted-foreground">#{c.chunk_index}</span>
                        {c.heading && <span className="font-medium">{c.heading}</span>}
                        <span
                          className="ml-auto rounded px-1.5 text-[11px]"
                          style={{
                            color: c.has_embedding ? "var(--signal-ok)" : "var(--muted-foreground)",
                            background: c.has_embedding
                              ? "color-mix(in srgb, var(--signal-ok) 12%, transparent)"
                              : "color-mix(in srgb, var(--muted-foreground) 12%, transparent)",
                          }}
                        >
                          {c.has_embedding ? `已向量化 · ${c.embed_model || "embedding"}` : "未向量化"}
                        </span>
                      </div>
                      <div className="mt-1.5 max-h-40 overflow-y-auto whitespace-pre-wrap break-words text-[12.5px] leading-relaxed">
                        {c.content}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div className="mb-1.5 text-[12px] font-medium text-muted-foreground">原文</div>
                <div className="max-h-64 overflow-y-auto whitespace-pre-wrap break-words rounded border border-border/60 px-3 py-2 font-mono text-[12px] leading-relaxed">
                  {detail.document.content || "（无正文）"}
                </div>
              </div>
            </>
          )}
        </div>

        <DialogFooter>
          <Button size="sm" variant="secondary" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ── 向量嵌入配置弹窗 ────────────────────────────────────────────────────────
function EmbedSettingsDialog({
  open,
  settings,
  onOpenChange,
  onSaved,
}: {
  open: boolean;
  settings: KnowledgeEmbedSettings | null;
  onOpenChange: (open: boolean) => void;
  onSaved: (next: KnowledgeEmbedSettings) => void;
}) {
  const [baseUrl, setBaseUrl] = React.useState("");
  const [model, setModel] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [clearKey, setClearKey] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setBaseUrl(settings?.base_url || "");
    setModel(settings?.model || "");
    setApiKey("");
    setClearKey(false);
    setSaving(false);
    setTesting(false);
  }, [open, settings]);

  async function save() {
    if (saving) return;
    setSaving(true);
    try {
      const next = await api.saveKnowledgeSettings({
        base_url: baseUrl.trim(),
        model: model.trim(),
        api_key: apiKey.trim() || undefined,
        clear_api_key: clearKey && !apiKey.trim(),
      });
      onSaved(next);
      onOpenChange(false);
    } catch (e) {
      toast.error("保存向量配置失败：" + errText(e));
    } finally {
      setSaving(false);
    }
  }

  async function test() {
    if (testing) return;
    setTesting(true);
    try {
      const r = await api.testKnowledgeEmbedding();
      toast.success(`连接成功：模型 ${r.model}，向量维度 ${r.dim}，耗时 ${r.latency_ms}ms`);
    } catch (e) {
      toast.error("连接测试失败：" + errText(e));
    } finally {
      setTesting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>向量嵌入配置</DialogTitle>
          <DialogDescription>
            接入 OpenAI 兼容的 /embeddings 接口（如 OpenAI、SiliconFlow、通义等）。不配置时知识库按关键词（BM25 风格）检索，
            配置后自动切换为「关键词 + 向量」混合检索。留空两项并保存可关闭向量检索。
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-3 py-1">
          <div className="grid gap-1.5">
            <Label htmlFor="kb-embed-base">向量接口 Base URL</Label>
            <Input
              id="kb-embed-base"
              className="font-mono text-[12.5px]"
              placeholder="https://api.siliconflow.cn/v1"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
            />
            <p className="text-[11.5px] text-muted-foreground">请求路径为 Base URL + /embeddings</p>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="kb-embed-model">向量模型名</Label>
            <Input
              id="kb-embed-model"
              className="font-mono text-[12.5px]"
              placeholder="BAAI/bge-m3"
              value={model}
              onChange={(e) => setModel(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="kb-embed-key">API Key</Label>
            <Input
              id="kb-embed-key"
              type="password"
              placeholder={settings?.has_key ? "已保存密钥，留空表示不修改" : "本地或无需鉴权的接口可留空"}
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
            {settings?.has_key && (
              <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
                <Checkbox
                  checked={clearKey}
                  onCheckedChange={(v) => setClearKey(v === true)}
                  aria-label="清除已保存的 API Key"
                />
                清除已保存的 API Key
              </label>
            )}
          </div>
          <p className="rounded bg-foreground/[0.03] px-2.5 py-2 text-[11.5px] leading-relaxed text-muted-foreground">
            「连接测试」使用已经保存的配置发起一次真实请求（先用「测试」文案向量化）。 更换接口或模型后，请回到页面点击「重建全部索引」，
            让已有文档使用新模型重新向量化；未重建的旧向量不会参与新的混合检索。
          </p>
        </div>

        <DialogFooter className="flex-wrap gap-2 sm:justify-between">
          <Button size="sm" variant="outline" onClick={() => void test()} disabled={testing || saving}>
            {testing ? "测试中…" : "连接测试（已保存配置）"}
          </Button>
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
              取消
            </Button>
            <Button onClick={() => void save()} disabled={saving}>
              {saving ? "保存中…" : "保存配置"}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ── 知识库主页面 ────────────────────────────────────────────────────────────
export default function KnowledgePage() {
  const [data, setData] = React.useState<KnowledgeOverview | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [docFilter, setDocFilter] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [searchCategory, setSearchCategory] = React.useState("");
  const [topK, setTopK] = React.useState("5");
  const [searching, setSearching] = React.useState(false);
  const [searchResult, setSearchResult] = React.useState<KnowledgeSearchResponse | null>(null);
  const [editorOpen, setEditorOpen] = React.useState(false);
  const [editingDoc, setEditingDoc] = React.useState<KnowledgeDocument | null>(null);
  const [detailId, setDetailId] = React.useState<number | null>(null);
  const [embedOpen, setEmbedOpen] = React.useState(false);
  const [togglingId, setTogglingId] = React.useState<number | null>(null);
  const [reindexBusy, setReindexBusy] = React.useState<number | "all" | null>(null);
  const [testingEmbed, setTestingEmbed] = React.useState(false);

  const load = React.useCallback(
    async (manual = false, filter = docFilter) => {
      if (manual) setLoading(true);
      try {
        const ov = await api.knowledge(filter);
        setData(ov);
        setError("");
        // 当前分类下已没有文档（例如删除了最后一个）时回到全部分类。
        if (filter && !ov.categories.includes(filter) && ov.documents.length === 0) {
          setDocFilter("");
        }
      } catch (e) {
        setError("加载知识库失败：" + errText(e));
      } finally {
        setLoading(false);
      }
    },
    [docFilter],
  );

  React.useEffect(() => {
    void load(true, docFilter);
  }, [docFilter, load]);

  async function refreshLogs() {
    try {
      const logs = await api.knowledgeLogs(20);
      setData((prev) => (prev ? { ...prev, logs } : prev));
    } catch {
      // 日志刷新失败不影响检索结果展示
    }
  }

  async function runSearch() {
    const q = query.trim();
    if (!q || searching) return;
    setSearching(true);
    try {
      const n = Number(topK);
      const r = await api.searchKnowledge({
        query: q,
        category: searchCategory || undefined,
        top_k: Number.isFinite(n) && n > 0 ? n : 5,
      });
      setSearchResult(r);
      void refreshLogs();
    } catch (e) {
      toast.error("检索失败：" + errText(e));
    } finally {
      setSearching(false);
    }
  }

  async function toggleDoc(doc: KnowledgeDocument, enabled: boolean) {
    setTogglingId(doc.id);
    try {
      await api.toggleKnowledgeDocument(doc.id, enabled);
      toast.success(enabled ? `已启用「${doc.title}」` : `已停用「${doc.title}」`);
      await load(false, docFilter);
    } catch (e) {
      toast.error("切换失败：" + errText(e));
    } finally {
      setTogglingId(null);
    }
  }

  async function deleteDoc(doc: KnowledgeDocument) {
    try {
      await api.deleteKnowledgeDocument(doc.id);
      toast.success(`已删除「${doc.title}」`);
      if (editingDoc?.id === doc.id) setEditingDoc(null);
      if (detailId === doc.id) setDetailId(null);
      await load(false, docFilter);
      void refreshLogs();
    } catch (e) {
      toast.error("删除失败：" + errText(e));
    }
  }

  async function reindexOne(doc: KnowledgeDocument) {
    if (reindexBusy !== null) return;
    setReindexBusy(doc.id);
    try {
      const r = await api.reindexKnowledgeDocument(doc.id);
      if (r.embed_error) {
        toast.warning(`「${doc.title}」已重建分块（${r.document.chunk_count} 块），但向量化失败：${r.embed_error}`);
      } else {
        toast.success(
          `「${doc.title}」已重建索引：${r.document.chunk_count} 块${r.document.embed_model ? `，${r.document.embed_model}` : ""}`,
        );
      }
      await load(false, docFilter);
    } catch (e) {
      toast.error("重建索引失败：" + errText(e));
    } finally {
      setReindexBusy(null);
    }
  }

  async function reindexAll() {
    if (reindexBusy !== null) return;
    setReindexBusy("all");
    try {
      const r = await api.reindexAllKnowledge();
      if (r.failed > 0 || r.embed_failed > 0) {
        toast.warning(
          `重建完成：成功 ${r.succeeded}/${r.total}，失败 ${r.failed}，向量化失败 ${r.embed_failed}${
            r.errors.length ? `（${r.errors[0]}）` : ""
          }`,
        );
      } else {
        toast.success(`全部重建完成：${r.succeeded}/${r.total} 篇文档已更新索引`);
      }
      await load(false, docFilter);
    } catch (e) {
      toast.error("全量重建索引失败：" + errText(e));
    } finally {
      setReindexBusy(null);
    }
  }

  async function testEmbed() {
    if (testingEmbed) return;
    setTestingEmbed(true);
    try {
      const r = await api.testKnowledgeEmbedding();
      toast.success(`连接成功：模型 ${r.model}，向量维度 ${r.dim}，耗时 ${r.latency_ms}ms`);
    } catch (e) {
      toast.error("连接测试失败：" + errText(e));
    } finally {
      setTestingEmbed(false);
    }
  }

  const docs = data?.documents ?? [];
  const categories = data?.categories ?? [];
  const stats = data?.stats;
  const embed = data?.embed;

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        title="知识检索"
        subtitle="平台安全知识库 RAG：维护漏洞原理、检测步骤与绕过笔记，自动分块建立索引；支持关键词与可选向量混合检索，并在对话、规划与任务执行中按需自动注入参考片段。"
        meta={
          <>
            <Signal
              tone={error ? "bad" : embed?.configured ? "ok" : "trace"}
              label={error ? "加载失败" : embed?.configured ? "混合检索已配置" : "关键词检索模式"}
              pulse={false}
            />
            <span className="tech text-[12px] text-muted-foreground">
              {stats ? `${stats.documents} 篇文档 · ${stats.chunks} 分块` : "加载中…"}
            </span>
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" onClick={() => void load(true, docFilter)} disabled={loading}>
              <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
              刷新
            </Button>
            <Button size="sm" variant="outline" onClick={() => setEmbedOpen(true)}>
              <Settings2Icon className="size-3.5" />
              向量配置
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void reindexAll()}
              disabled={reindexBusy !== null || docs.length === 0}
            >
              <RefreshCwIcon className={reindexBusy === "all" ? "size-3.5 animate-spin" : "size-3.5"} />
              {reindexBusy === "all" ? "重建中…" : "重建全部索引"}
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setEditingDoc(null);
                setEditorOpen(true);
              }}
            >
              <PlusIcon className="size-3.5" />
              新建文档
            </Button>
          </div>
        }
      />

      {error && (
        <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">
          {error}
        </div>
      )}

      {stats && embed && (
        <DeckGrid cols={4}>
          <DeckCell
            label="知识文档"
            value={stats.documents}
            unit="篇"
            hint={`${stats.enabled} 篇启用 · 共 ${stats.total_chars} 字`}
            tone="primary"
          />
          <DeckCell
            label="知识分块"
            value={stats.chunks}
            unit="块"
            hint={`每块约 ${embed.chunk_size} 字 · 重叠 ${embed.chunk_overlap} 字`}
            tone={stats.chunks > 0 ? "ok" : "trace"}
          />
          <DeckCell
            label="已向量化"
            value={stats.embedded_chunks}
            unit="块"
            hint={embed.configured ? `${embed.model || "embedding"} · 混合检索` : "未配置向量模型 · 关键词检索"}
            tone={embed.configured ? (stats.embedded_chunks > 0 ? "ok" : "warn") : "trace"}
          />
          <DeckCell
            label="自动注入"
            value={data?.recall_enabled ? "开" : "关"}
            hint={
              stats.last_indexed_at
                ? `最近索引 ${fmtKnowledgeTime(stats.last_indexed_at)}`
                : "尚未建立索引"
            }
            tone={data?.recall_enabled ? "ok" : "trace"}
          />
        </DeckGrid>
      )}

      <Deck
        title="知识检索测试"
        hint="关键词（内置安全同义词扩展，如 打点↔信息收集、RCE↔命令执行）+ 可选向量混合检索；内容只作参考，结论需实测验证"
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[240px] flex-1">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                className="h-9 pl-8 text-[13px]"
                placeholder="输入问题或关键词，如：布尔盲注怎么判断 / Log4j JNDI 利用 / Shiro 550 检测"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void runSearch();
                }}
              />
            </div>
            <select
              className="h-9 rounded-md border border-input bg-transparent px-2.5 text-[12.5px]"
              value={searchCategory}
              onChange={(e) => setSearchCategory(e.target.value)}
              aria-label="检索分类"
            >
              <option value="">全部分类</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
            <select
              className="h-9 rounded-md border border-input bg-transparent px-2.5 text-[12.5px]"
              value={topK}
              onChange={(e) => setTopK(e.target.value)}
              aria-label="返回条数"
            >
              {[3, 5, 8, 10].map((n) => (
                <option key={n} value={String(n)}>
                  取前 {n} 条
                </option>
              ))}
            </select>
            <Button size="sm" onClick={() => void runSearch()} disabled={searching || !query.trim()}>
              <SearchIcon className="size-3.5" />
              {searching ? "检索中…" : "检索"}
            </Button>
          </div>

          {searchResult && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
                <Signal
                  tone={searchResult.mode === "hybrid" ? "ok" : "trace"}
                  label={modeLabel(searchResult.mode)}
                  pulse={false}
                />
                <span>
                  命中 {searchResult.hits.length} 条 · 用时 {searchResult.latency_ms}ms · 索引{" "}
                  {searchResult.indexed_chunks} 块
                </span>
                {searchResult.embed_error && (
                  <span className="text-[var(--signal-warn)]">向量检索失败，已退回关键词：{searchResult.embed_error}</span>
                )}
              </div>
              {searchResult.hits.length === 0 ? (
                <p className="rounded border border-border/60 py-6 text-center text-[12.5px] text-muted-foreground">
                  没有命中任何知识片段：可换个更具体的关键词，或检查文档是否已启用/已录入相关内容。
                </p>
              ) : (
                <div className="space-y-2">
                  {searchResult.hits.map((h) => (
                    <div key={`${h.chunk_id}-${h.document_id}`} className="rounded border border-border/65 px-3 py-2">
                      <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
                        <span className="font-medium">{h.title}</span>
                        {h.category && (
                          <span className="rounded bg-foreground/[0.06] px-1.5 text-[11px] text-muted-foreground">
                            {h.category}
                          </span>
                        )}
                        {h.heading && <span className="text-[12px] text-muted-foreground">{h.heading}</span>}
                        <span className="ml-auto font-mono text-[11.5px] text-[var(--signal-ok)]">
                          综合 {h.score.toFixed(3)}
                        </span>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          关键词 {h.lexical_score.toFixed(3)} · 向量 {h.vector_score.toFixed(3)}
                        </span>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-6 px-2 text-[11.5px]"
                          onClick={() => setDetailId(h.document_id)}
                        >
                          <EyeIcon className="size-3" />
                          查看文档
                        </Button>
                      </div>
                      <div className="mt-1.5 max-h-36 overflow-y-auto whitespace-pre-wrap break-words text-[12.5px] leading-relaxed text-foreground/90">
                        {h.content}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </Deck>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
        <Deck
          title="知识文档"
          hint={`${docs.length} 篇${docFilter ? ` · 分类「${docFilter}」` : ""}`}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <select
                className="h-8 rounded-md border border-input bg-transparent px-2 text-[12px]"
                value={docFilter}
                onChange={(e) => setDocFilter(e.target.value)}
                aria-label="按分类筛选文档"
              >
                <option value="">全部分类</option>
                {categories.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setEditingDoc(null);
                  setEditorOpen(true);
                }}
              >
                <PlusIcon className="size-3.5" />
                新建文档
              </Button>
            </div>
          }
        >
          {docs.length === 0 ? (
            <div className="flex flex-col items-center gap-3 rounded border border-border/65 py-12 text-center">
              <LibraryIcon className="size-8 text-muted-foreground/60" />
              <p className="text-[13px] text-muted-foreground">
                {docFilter ? `分类「${docFilter}」下还没有文档。` : "知识库还没有内容。"}
              </p>
              <p className="max-w-md text-[12px] leading-relaxed text-muted-foreground/80">
                点击「新建文档」粘贴或读入 Markdown / 文本笔记。保存后自动按标题与段落分块，配置了向量模型会同时生成向量；
                对话与任务执行时会自动检索并注入最相关的片段。
              </p>
              <Button
                size="sm"
                onClick={() => {
                  setEditingDoc(null);
                  setEditorOpen(true);
                }}
              >
                <PlusIcon className="size-3.5" />
                新建第一篇文档
              </Button>
            </div>
          ) : (
            <div className="divide-y divide-border/50 border border-border/65">
              {docs.map((doc) => (
                <div
                  key={doc.id}
                  className="flex flex-col gap-2 px-3 py-2.5 transition-colors hover:bg-foreground/[0.02] sm:flex-row sm:items-start sm:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      <span className="font-medium text-[13px]">{doc.title}</span>
                      {doc.category && (
                        <span className="rounded bg-foreground/[0.06] px-1.5 text-[11px] text-muted-foreground">
                          {doc.category}
                        </span>
                      )}
                      {(doc.tags || []).map((t) => (
                        <span
                          key={t}
                          className="rounded border border-border/70 px-1.5 text-[11px] text-muted-foreground"
                        >
                          {t}
                        </span>
                      ))}
                      {!doc.enabled && (
                        <span className="rounded bg-[var(--signal-warn)]/12 px-1.5 text-[11px] text-[var(--signal-warn)]">
                          已停用
                        </span>
                      )}
                    </div>
                    <p className="line-clamp-2 text-[12px] leading-relaxed text-muted-foreground">
                      {doc.preview || "（无摘要）"}
                    </p>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground">
                      <span>#{doc.id}</span>
                      <span>{doc.char_count} 字</span>
                      <span>{doc.chunk_count} 分块</span>
                      <span style={{ color: doc.embed_model ? "var(--signal-ok)" : "var(--muted-foreground)" }}>
                        {doc.embed_model ? `向量 ${doc.embed_model}` : "未向量化"}
                      </span>
                      <span>更新 {fmtKnowledgeTime(doc.updated_at)}</span>
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-1">
                    <Button size="sm" variant="ghost" title="查看正文与分块" onClick={() => setDetailId(doc.id)}>
                      <EyeIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setEditingDoc(doc);
                        setEditorOpen(true);
                      }}
                    >
                      <PencilIcon className="size-3.5" />
                      编辑
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      title="重新分块并向量化"
                      disabled={reindexBusy !== null}
                      onClick={() => void reindexOne(doc)}
                    >
                      <RefreshCwIcon className={reindexBusy === doc.id ? "size-3.5 animate-spin" : "size-3.5"} />
                    </Button>
                    <Switch
                      aria-label={`启用或停用 ${doc.title}`}
                      checked={doc.enabled}
                      disabled={togglingId === doc.id}
                      onCheckedChange={(v) => void toggleDoc(doc, v)}
                    />
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button size="sm" variant="ghost" className="text-muted-foreground hover:text-[var(--signal-bad)]">
                          <Trash2Icon className="size-3.5" />
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>删除知识文档「{doc.title}」？</AlertDialogTitle>
                          <AlertDialogDescription>
                            将同时删除它的 {doc.chunk_count} 个知识分块与向量索引。此操作不可撤销。
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>取消</AlertDialogCancel>
                          <AlertDialogAction onClick={() => void deleteDoc(doc)}>删除</AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Deck>

        <div className="flex flex-col gap-4">
          <Deck title="检索配置" hint="嵌入模型与注入开关">
            {embed ? (
              <div className="space-y-3 text-[12.5px]">
                <div className="flex items-center justify-between gap-3 border-b border-border/50 pb-2">
                  <span className="text-muted-foreground">检索模式</span>
                  <Signal
                    tone={embed.configured ? "ok" : "trace"}
                    label={embed.configured ? "混合检索（关键词 + 向量）" : "关键词检索（BM25 风格）"}
                    pulse={false}
                  />
                </div>
                <div className="grid grid-cols-[84px_minmax(0,1fr)] gap-x-2 gap-y-1">
                  <span className="text-muted-foreground">向量接口</span>
                  <span className="truncate font-mono text-[12px]">{embed.base_url || "未配置"}</span>
                  <span className="text-muted-foreground">向量模型</span>
                  <span className="truncate font-mono text-[12px]">{embed.model || "未配置"}</span>
                  <span className="text-muted-foreground">API Key</span>
                  <span>{embed.has_key ? "已保存（不回显）" : "未设置"}</span>
                  <span className="text-muted-foreground">分块参数</span>
                  <span>
                    {embed.chunk_size} 字 / 重叠 {embed.chunk_overlap} 字
                  </span>
                  <span className="text-muted-foreground">同义词扩展</span>
                  <span>已启用（内置安全词表，如 打点↔信息收集、RCE↔命令执行）</span>
                  <span className="text-muted-foreground">索引缓存</span>
                  <span>内存缓存（预分词 + 向量），文档变更自动重建</span>
                  <span className="text-muted-foreground">自动注入</span>
                  <span style={{ color: data?.recall_enabled ? "var(--signal-ok)" : "var(--muted-foreground)" }}>
                    {data?.recall_enabled ? "已开启（对话 / 规划 / 执行）" : "已关闭（工具仍可按需检索）"}
                  </span>
                </div>
                <div className="flex flex-wrap gap-2 pt-1">
                  <Button size="sm" variant="outline" onClick={() => setEmbedOpen(true)}>
                    <Settings2Icon className="size-3.5" />
                    配置向量模型
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => void testEmbed()}
                    disabled={!embed.configured || testingEmbed}
                  >
                    {testingEmbed ? "测试中…" : "连接测试"}
                  </Button>
                </div>
                <p className="text-[11.5px] leading-relaxed text-muted-foreground">
                  修改接口或模型后请点击「重建全部索引」，否则旧文档仍保留旧向量（或不含向量），不会参与新的混合检索。
                  自动注入总开关位于「系统配置 → 知识库检索注入」。
                </p>
              </div>
            ) : (
              <p className="text-[12.5px] text-muted-foreground">加载中…</p>
            )}
          </Deck>

          <Deck title="最近检索" hint="页面检索 / Agent 工具与自动注入">
            {data && data.logs.length > 0 ? (
              <div className="divide-y divide-border/50">
                {data.logs.map((l) => (
                  <div key={l.id} className="py-1.5 text-[12px]">
                    <div className="flex items-center gap-2">
                      <span className="min-w-0 flex-1 truncate">{l.query}</span>
                      <span className="shrink-0 font-mono text-[11px] text-muted-foreground">
                        {l.hit_count} 条 · {(l.top_score * 100).toFixed(0)}分
                      </span>
                    </div>
                    <div className="mt-0.5 flex flex-wrap gap-x-2 text-[11px] text-muted-foreground">
                      <span>{l.mode === "hybrid" ? "混合" : "关键词"}</span>
                      <span>{l.source === "ui" ? "页面" : l.source === "agent" ? "Agent" : l.source}</span>
                      {l.category && <span>{l.category}</span>}
                      <span>{l.latency_ms}ms</span>
                      <span>{fmtKnowledgeTime(l.created_at)}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="py-6 text-center text-[12px] text-muted-foreground">
                暂无检索记录。在上方输入关键词检索，或在对话/任务中触发自动检索。
              </p>
            )}
          </Deck>
        </div>
      </div>

      <DocEditorDialog
        open={editorOpen}
        doc={editingDoc}
        categories={categories}
        onOpenChange={(o) => {
          setEditorOpen(o);
          if (!o) setEditingDoc(null);
        }}
        onSaved={() => {
          setSearchResult(null);
          void load(false, docFilter);
        }}
      />

      <DocDetailDialog
        docId={detailId}
        open={detailId !== null}
        onOpenChange={(o) => {
          if (!o) setDetailId(null);
        }}
      />

      <EmbedSettingsDialog
        open={embedOpen}
        settings={embed ?? null}
        onOpenChange={setEmbedOpen}
        onSaved={(next) => {
          toast.success(
            next.configured ? "向量配置已保存，请按需重建全部索引" : "已关闭向量检索，当前按关键词模式检索",
          );
          void load(false, docFilter);
        }}
      />
    </div>
  );
}
