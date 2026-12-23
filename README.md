# cf-pics

基于全套 Cloudflare 资源构建的个人原图图床，读写域名分离、零构建依赖、零出口流量费。

## 特性

- **原图直出，零压缩**：不做服务端转码或画质压缩，原样写入 Cloudflare R2，通过独立 R2 Custom Domain 直连分发（不经过 Worker，不消耗 Worker 请求额度）。
- **MD5 内容寻址与自动去重**：对象键固定为 `<md5>.<ext>`，重复上传自动秒传返回已有直链，并设置 `Cache-Control: public, max-age=31536000, immutable` 拉满 CDN 与浏览器缓存。
- **Magic Bytes 格式校验与尺寸解析**：纯 JS 校验真实图片文件头（支持 `jpg / png / gif / webp / avif / bmp / ico / svg`），同步提取原图分辨率用于画廊排版。
- **完整画廊管理**：支持拖拽、选择、`Cmd+V / Ctrl+V` 剪贴板粘贴上传；支持按文件名 / 备注 / MD5 搜索、按格式与多标签筛选、详情编辑及批量复制/删除。
- **双轨鉴权**：
  - Web 管理后台使用 **Cloudflare Access** 保护（并在 Worker 内校验 JWT 签名）；
  - 客户端上传接口 `POST /api/upload` 绕过 Access 登录页，由 Worker 使用 `Authorization: Bearer <API_TOKEN>`（常量时间比对）鉴权，无缝兼容 **PicGo / uPic / ShareX / curl**。
- **零构建依赖**：Worker 后端与前端均为原生 ES Module + 纯 CSS，无需打包步骤。

## 架构

```text
 浏览器 / PicGo 客户端
        │
        ▼
  pics.example.com (Cloudflare Worker + Static Assets)
   ├─ 管理后台 SPA (受 Cloudflare Access 保护)
   ├─ /api/*       (JWT / Bearer Token 鉴权)
   ├──► Cloudflare R2 (原图存储，Key: <md5>.<ext>)
   └──► Cloudflare D1 (图片元数据、标签与检索索引)
        │
        ▼ R2 Custom Domain (直出，不经 Worker)
  https://i.example.com/<md5>.<ext>
```

## 目录结构

```text
.
├── src/worker.mjs              # Worker 后端（鉴权、图片头解析、MD5 去重、R2/D1 API）
├── public/                     # 静态管理后台（零构建 SPA）
│   ├── index.html
│   ├── styles.css
│   ├── app.js
│   └── favicon.svg
├── migrations/0001_init.sql    # D1 数据库表结构
├── cloudflare.config.example.ts
└── LICENSE                     # MIT + NO CLAUDE License (MITNC-1.0)
```

## 快速部署

1. **创建 R2 存储桶并绑定分发域名**
   - 创建 R2 Bucket（如 `cf-pics`），为其绑定独立的公开 Custom Domain（如 `i.example.com`）。

2. **创建 D1 数据库并初始化表结构**
   - 创建 D1 Database（如 `cf-pics`），执行 `migrations/0001_init.sql`。

3. **配置 Cloudflare Access（推荐）**
   - 为管理后台域名（如 `pics.example.com`）创建 Self-Hosted Access 应用，仅允许自己的邮箱登录，记下 **Application Audience (AUD) Tag**。
   - 为上传路径 `pics.example.com/api/upload` 创建一条独立 Self-Hosted Access 应用并配置 `Bypass Everyone`，方便第三方客户端通过 API Token 上传。

4. **配置并部署 Worker**
   - 复制 `cloudflare.config.example.ts` 为 `cloudflare.config.ts`，填入你的域名、`database_id`、`ACCESS_TEAM_DOMAIN` 与 `ACCESS_AUD`。
   - 设置 Worker Secret `API_TOKEN`（用于客户端 Bearer 鉴权），使用 `cf deploy` 部署。

## 客户端对接示例

### PicGo（`web-uploader` 插件）

```text
API地址:     https://pics.example.com/api/upload
POST参数名:  file
JSON路径:    url
自定义请求头: {"Authorization": "Bearer YOUR_API_TOKEN"}
```

### curl

```bash
curl -X POST "https://pics.example.com/api/upload" \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -F "file=@./photo.png" \
  -F "tags=博客,截图"
```

## API 概览

| 方法与路径 | 说明 |
| :--- | :--- |
| `POST /api/upload` | 支持 `multipart/form-data`（单图/多图）或原始二进制上传，支持可选 `tags`、`note` |
| `GET /api/images` | 分页查询图片列表，支持 `q` / `tag` / `ext` / `page` / `limit` |
| `GET /api/tags` | 获取标签及格式计数 |
| `PATCH /api/images/:md5` | 更新备注与标签 |
| `DELETE /api/images/:md5` | 删除单张原图（同步清理 R2 与 D1） |
| `POST /api/images/batch-delete` | 批量删除（JSON `{ "md5s": [...] }`） |
| `GET /api/me` | 返回当前登录身份与配置的 `cdnBaseUrl` |

## 协议

本项目采用 **[MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。
