# Clipboard 云剪贴板

Clipboard 是一个用 Spring Boot 2.7.18 搭建的网页剪贴板。你可以在电脑上粘贴截图、输入文字或拖入文件，再用另一台设备打开同一个页面，刷新列表后预览、复制或下载内容。数据保存在运行服务的机器上，无需数据库。

> 所有能访问服务的人都能查看、下载和删除共享内容。请在可信网络内使用，或在反向代理上配置身份验证和 HTTPS。上传密钥只用于加密上传内容，服务端会解密后保存，下载时无需密钥。

## 项目结构

前后端在同一个仓库中独立维护。前端使用原生 HTML、CSS 和 JavaScript，无需构建。Maven 只打包后端。

| 路径 | 用途 |
| --- | --- |
| [frontend/](frontend/) | 网页入口 `index.html` 和静态资源 `static/` |
| [src/main/java/](src/main/java/) | Spring Boot 启动类和剪贴板 API |
| [src/main/resources/](src/main/resources/) | 默认配置和本地开发配置 |
| [deploy/nginx.conf](deploy/nginx.conf) | Nginx 站点配置示例 |

## 本地开发

准备好 JDK 8 和 Maven 3.6.3 或更高版本的 Maven 3。在项目根目录执行以下命令，适用于 macOS 和 Linux。

```sh
mvn spring-boot:run -Dspring-boot.run.profiles=dev
```

使用 IntelliJ IDEA 时，也可以在 `ClipboardApplication` 的运行配置中将 **Active profiles** 设为 `dev`，将 **Working directory** 设为项目根目录。

打开 [本地云剪贴板](http://localhost:10100/)，输入一段文字并点击「开始上传」。上传成功后，列表中会出现一个 `.txt` 文件。

[开发配置](src/main/resources/application-dev.properties) 让 Spring Boot 直接读取工作目录下的 `frontend/`。修改页面或样式后刷新浏览器即可。如果 API 正常但首页返回 404，请检查是否启用了 `dev`，以及工作目录下是否存在 `frontend/index.html`。

## 使用 Nginx 部署

以下示例假设 Nginx 和 Java 服务运行在同一台服务器上，应用部署在 `/opt/clipboard/`。浏览器通过同一个域名访问网页和 API。

1. 在项目根目录执行 `mvn clean package`。将 `target/clipboard-1.0-SNAPSHOT.jar` 和整个 `frontend/` 目录复制到服务器的 `/opt/clipboard/` 下，保留 `frontend/static/` 的目录结构。
2. 在服务器上启动后端，使用默认配置。将服务绑定到本机，让 Nginx 统一接收外部请求。

   ```sh
   cd /opt/clipboard
   java -jar clipboard-1.0-SNAPSHOT.jar --server.address=127.0.0.1
   ```

3. 将 [Nginx 站点示例](deploy/nginx.conf) 放入 Nginx 的 `http` 块所包含的配置目录，例如 `/etc/nginx/conf.d/clipboard.conf`。将 `server_name` 改为实际域名，按需调整 `root` 和 `proxy_pass`。示例提供 HTTP 监听，跨设备使用时请在站点或上游网关配置 HTTPS。
4. 执行 `nginx -t` 检查配置，通过后执行 `nginx -s reload`。从站点首页打开剪贴板，访问同一域名下的 `/api/clipboard/queryAllFiles` 应返回 JSON 文件列表。

只改前端时，更新服务器上的 `frontend/` 即可。只改后端时，重新打包、替换 JAR 并重启 Java 服务。升级时保持工作目录不变，以便继续访问已上传的文件。

跨设备上传需要浏览器支持 Web Crypto。浏览器通常只在 HTTPS 或 `localhost` 下提供该功能。如果用局域网 IP 通过 HTTP 打开页面后能查看列表却无法上传，请改用 HTTPS。

## 使用方法

| 操作 | 方法 |
| --- | --- |
| 保存文字 | 输入文字，按需填写文件名，点击「开始上传」。省略扩展名时自动补上 `.txt`。 |
| 分享截图 | 在页面中按 `⌘V` 或 `Ctrl+V` 粘贴图片，页面会立即上传。可在粘贴前填写文件名。 |
| 上传文件 | 选择文件后点击「开始上传」，或直接拖入上传区。默认每片 2 MB，同时上传 3 片，可在「上传优化选项」中调整。 |
| 取回内容 | 在接收设备上打开或刷新页面，点击文件卡片上的预览或下载按钮。文本加载后可以直接复制。 |
| 保留文件 | 点击「加入保护」可跳过定时清理。受保护的文件仍可手动删除。 |

## 配置与存储

默认配置见 [application.properties](src/main/resources/application.properties)。可以用环境变量覆盖配置，例如用 `SERVER_PORT` 修改默认端口 `10100`，用 `AES_SECRET_KEY` 修改上传密钥。更换密钥后，在页面底部展开「AES密钥管理」，输入相同的值并点击「记住密钥」。浏览器只在当前标签页的会话中保存它。

服务在启动时的工作目录下创建两个目录，每小时执行一次清理。

| 目录 | 内容 | 清理规则 |
| --- | --- | --- |
| `temp_files/` | 文本、图片和合并后的文件 | 上传超过 3 小时且未加入保护的文件会在下次检查时删除。 |
| `file_chunks/` | 上传中的文件分片 | 分片会话目录超过 24 小时未修改时清理。 |

文件创建时间和保护名单只保存在内存中。服务重启后，磁盘上的旧文件仍可访问，但会失去保护标记，也不会再按 3 小时规则自动清理。长期运行时请定期检查磁盘占用。

默认每个 multipart 文件上限为 100 MB，整个请求上限为 110 MB。网页按分片发送文件，这两个限制适用于单次请求。文本上传另有 1 GiB 的总容量检查，分片上传未执行这项检查。
