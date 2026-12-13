# NetRelay

NetRelay 是一款基于 **Android VpnService + Jetpack Compose (Material 3)** 构建的轻量级全机流量代理与智能分流客户端。内置用户态 TUN 协议栈（IPv4 TCP / UDP / DNS 解析与分流），支持 **mTLS 双向认证加密多路复用隧道**、**SOCKS5** 与 **HTTP/HTTPS CONNECT** 代理协议，同时适配手机竖屏与平板/折叠屏宽屏设备。

---

## 目录

- [核心特性](#核心特性)
- [项目结构](#项目结构)
- [编译环境搭建](#编译环境搭建)
- [编译、测试与打包](#编译测试与打包)
- [APK 安装指南](#apk-安装指南)
- [详细使用说明](#详细使用说明)
- [常见问题排查](#常见问题排查)

---

## 核心特性

- **多协议代理支持**
  - **mTLS 加密隧道 (`MTLS_MUX`)**：默认端口 `8443`，支持导入 `.p12` / `.pfx` / `.bks` 客户端证书及可选独立 CA 证书；支持单物理 TLS 连接多路复用二进制帧传输，内置写空闲心跳（20s）与读空闲超时重连（60s）。
  - **SOCKS5**：默认端口 `1080`，支持无认证及用户名/密码认证。
  - **HTTP / HTTPS CONNECT**：默认端口 `8080`，支持 Basic Auth 身份认证。
- **用户态 TUN 透明代理与智能 DNS**
  - 无需 Root 权限，通过系统 `VpnService` 接管设备流量。
  - 默认优先使用当前物理网卡（Wi-Fi / 蜂窝网络）DNS；当本地 DNS 超时、失败或返回异常劫持结果时，自动回落通过代理隧道以 TCP DNS 解析。
- **智能探测与同主域名联动分流**
  - 支持精确域名、站点:端口（如 `example.com:443`）、泛域名（如 `*.openai.com`）、单 IP 与 CIDR 网段（如 `192.168.10.0/24`）。
  - **自动探测与远程锁定**：在“智能探测”模式下，首次访问目标会检测本地可达性（含 HTTP/HTTPS 7 层状态码与本地劫持重定向检测）；若本地不可达且远端可用，将自动锁定为**强制远程转发**，后续访问不再重测，且不会被“清空自动”或“重测缓存”清除。
  - **同主域名免测继承与自动升级**：当主域名或任一子域名（如 `x.com` 或 `api.x.com`）被判定或手动设为远程转发时，同主域名下已有自动规则（如 `img.x.com`）会立即自动升级为强制远程转发，后续新子域名也将免测直接通过服务端转发并自动写入规则；手动强制设为本地直连的规则始终优先保留。
- **自适应界面与实时诊断**
  - 手机端使用底部导航栏，平板/宽屏（宽度 ≥ `600dp`）自动切换侧边 `NavigationRail` 与双栏布局。
  - 实时统计上下行速率、累计流量、活跃 TCP 会话数、节点延迟测试，并提供分流探测记录与分级协议日志查看。

---

## 项目结构

```text
.
├── app/
│   ├── build.gradle.kts                 # 应用模块构建配置 (applicationId / SDK / 依赖)
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml      # 权限、ProxyVpnService、开机广播声明
│       │   ├── java/com/example/
│       │   │   ├── MainActivity.kt      # 应用入口、导航框架与权限申请
│       │   │   ├── data/                # DataStore 持久化仓库 (节点/规则/设置)
│       │   │   ├── model/               # 数据模型与枚举定义
│       │   │   ├── proxy/               # 协议编解码、mTLS 客户端、分流匹配器、遥测总线
│       │   │   ├── ui/                  # ViewModel、Compose 主题与四大功能界面
│       │   │   └── vpn/                 # VpnService、开机启动、TUN 数据包引擎
│       │   └── res/                     # 图标、主题、字符串等资源
│       └── test/java/com/example/
│           └── ProxyProtocolUnitTest.kt # 协议编解码、包解析、分流逻辑单元测试
├── .github/workflows/build-apk.yml      # GitHub Actions 自动构建 Debug APK 配置
├── build_apk.bat                        # Windows 一键编译打包 Debug APK 脚本
├── convert_keystore_to_p12.bat          # Windows 下将 JKS (.keystore) 转为 .p12 的脚本
├── debug.keystore.base64                # 默认调试签名 Base64 备份
├── gradle/libs.versions.toml            # Gradle Version Catalog 依赖版本目录
├── gradle.properties                    # Gradle JVM 与构建优化配置
└── settings.gradle.kts                  # Gradle 项目与仓库配置
```

---

## 编译环境搭建

### 1. 基础环境要求

| 组件 | 要求 / 项目配置 | 说明 |
| --- | --- | --- |
| **JDK** | **JDK 17 及以上**（推荐 Eclipse Temurin JDK 17） | AGP `9.1.1` 与 Gradle `9.3.1` 需 JDK 17+ 运行，代码编译兼容 Java 11 |
| **Android Gradle Plugin** | `9.1.1` | 已在 `gradle/libs.versions.toml` 配置 |
| **Gradle** | `9.3.1` | 可使用项目自带 `./gradlew` / `gradlew.bat` 自动下载使用 |
| **Kotlin** | `2.4.21` | 内置 Compose Compiler 插件 |
| **Android SDK** | `compileSdk = 36`（含 `36.1`）、`targetSdk = 36`、`minSdk = 24` | 需安装 `platforms;android-36`、`build-tools;36.0.0`、`platform-tools` |

### 2. 配置环境变量

#### Windows
1. 安装 **JDK 17** 与 **Android Studio**（或 Android Command-line Tools）。
2. 在 Android Studio 打开 **Settings -> Languages & Frameworks -> Android SDK**：
   - **SDK Platforms**：勾选 **Android 16 (API 36)**。
   - **SDK Tools**：勾选 **Android SDK Build-Tools 36.0.0** 与 **Android SDK Platform-Tools**。
3. 配置系统环境变量：
   - `JAVA_HOME`：`C:\Program Files\Eclipse Adoptium\jdk-17.x.x`（按实际路径填写）
   - `ANDROID_HOME`：`%LOCALAPPDATA%\Android\Sdk`（或你的 SDK 安装目录）
   - 在 `Path` 中追加：`%JAVA_HOME%\bin` 与 `%ANDROID_HOME%\platform-tools`
4. 验证环境（打开终端执行）：
   ```bat
   java -version
   adb version
   ```

#### macOS / Linux
1. 安装 JDK 17 与 Android SDK（通过 Android Studio 或 `sdkmanager`）：
   ```bash
   sdkmanager "platform-tools" "platforms;android-36" "platforms;android-36.1" "build-tools;36.0.0"
   ```
2. 在 `~/.bashrc` 或 `~/.zshrc` 中添加环境变量：
   ```bash
   export JAVA_HOME=/path/to/jdk-17
   export ANDROID_HOME=$HOME/Android/Sdk
   export ANDROID_SDK_ROOT=$ANDROID_HOME
   export PATH=$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$PATH
   ```
3. 使配置生效并检查：
   ```bash
   source ~/.zshrc
   java -version
   ```

> **提示**：不建议手动新建 `local.properties` 覆盖 SDK 路径，统一通过 `ANDROID_HOME` / `ANDROID_SDK_ROOT` 管理更兼容命令行与 CI 构建。

---

## 编译、测试与打包

### 1. 准备 Debug 调试签名

项目 `app/build.gradle.kts` 默认读取根目录 `debug.keystore`。如果根目录尚无 `debug.keystore`，可任选以下方式还原或生成：

- **Linux / macOS**：
  ```bash
  base64 -d debug.keystore.base64 > debug.keystore
  ```
- **Windows**（或直接运行 `build_apk.bat` 自动完成）：
  ```bat
  certutil -decode -f debug.keystore.base64 debug.keystore
  ```
- 若需自行生成新调试签名：
  ```bash
  keytool -genkeypair -noprompt -keystore debug.keystore -storepass android -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US"
  ```

### 2. 编译 Debug APK

#### 方式一：Windows 一键打包脚本（推荐 Windows 用户）
直接双击或命令行运行根目录下的 `build_apk.bat`：
```bat
build_apk.bat
```
脚本会自动检测 JDK、查找 Android SDK、还原或生成 `debug.keystore`、调用本地 Gradle（或 `gradlew.bat`）执行编译，并将产物复制到根目录：
- `./NetRelay-debug.apk`

#### 方式二：Gradle 命令行编译
- **Linux / macOS**：
  ```bash
  chmod +x gradlew
  ./gradlew :app:assembleDebug
  ```
- **Windows**：
  ```bat
  gradlew.bat :app:assembleDebug
  ```
编译成功后，APK 输出路径为：
- `app/build/outputs/apk/debug/app-debug.apk`

#### 方式三：Android Studio 构建
1. 使用 Android Studio 打开项目根目录。
2. 等待 Gradle Sync 完成。
3. 顶部菜单选择 **Build -> Build App Bundle(s) / APK(s) -> Build APK(s)**，完成后点击右下角弹窗中的 **locate** 获取安装包。

### 3. 打包 Release 正式签名版本

`app/build.gradle.kts` 中 `release` 构建类型通过环境变量读取签名配置：

| 环境变量 | 说明 | 默认值 / 示例 |
| --- | --- | --- |
| `KEYSTORE_PATH` | 签名证书文件路径 | 默认 `${rootDir}/my-upload-key.jks` |
| `STORE_PASSWORD` | Keystore 仓库密码 | 必填 |
| `KEY_PASSWORD` | 别名密码（默认别名 `upload`） | 必填 |

设置环境变量后执行：
```bash
# 生成 Release APK
./gradlew :app:assembleRelease

# 或生成 Google Play AAB 包
./gradlew :app:bundleRelease
```
输出路径：
- APK：`app/build/outputs/apk/release/app-release.apk`
- AAB：`app/build/outputs/bundle/release/app-release.aab`

### 4. 运行单元测试

运行核心协议编解码、IP 包解析与分流规则匹配单元测试：
```bash
./gradlew :app:testDebugUnitTest --tests "com.example.ProxyProtocolUnitTest"
```

### 5. GitHub Actions 云端自动构建

仓库自带 `.github/workflows/build-apk.yml`，每次推送代码或在 GitHub Actions 页面手动触发 `workflow_dispatch` 时，会自动在 Ubuntu 环境搭建 JDK 17 与 Android SDK 36 并产出 `NetRelay-debug-apk` 构建制品，无需本地环境即可直接下载 APK。

---

## APK 安装指南

### 1. 通过 ADB 命令行安装（连接电脑调试）

1. 在 Android 手机或平板的「设置 -> 关于手机/平板」中连续点击 **版本号** 开启开发者模式，进入「开发者选项」开启 **USB 调试**（或无线调试）。
2. 连接电脑并确认设备在线：
   ```bash
   adb devices
   ```
3. 安装 APK（`-r` 支持保留数据覆盖安装）：
   ```bash
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```
   > 如果之前安装过不同签名版本的同包名应用（`com.aistudio.netrelay.vpkxmw`）导致 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`，请先卸载旧版本再安装：
   > ```bash
   > adb uninstall com.aistudio.netrelay.vpkxmw
   > adb install app/build/outputs/apk/debug/app-debug.apk
   > ```

### 2. 直接在手机 / 平板上安装

1. 将 `NetRelay-debug.apk`（或 `app-debug.apk`）通过数据线、局域网传输工具或云盘复制到设备存储。
2. 在文件管理器中点击 `.apk` 文件。
3. 如系统提示“禁止安装未知来源应用”，按引导授权文件管理器“允许安装来自此来源的应用”后确认安装。

### 3. 首次启动授权

- **通知权限（Android 13+）**：首次进入应用会申请 `POST_NOTIFICATIONS` 权限，建议允许，以便在前台保活通知栏查看当前代理状态与一键断开按钮。
- **VPN 权限**：首次点击连接按钮时，系统会弹出“网络连接请求”对话框，点击 **确定** 授予 `VpnService` 接管权限。
- **后台保活建议**：部分国产系统（如 HarmonyOS / MIUI / ColorOS）会在息屏后限制后台进程，建议在系统电池设置中将 NetRelay 设为“允许后台活动 / 不限制电池优化”。

---

## 详细使用说明

应用底部（宽屏/平板为左侧导航栏）共包含 **4 个核心页面**：**代理**、**节点**、**分流**、**日志**。

### 第一步：准备证书（仅 mTLS 加密隧道需要）

Android 系统无法直接读取 Java 服务端常用的 `.jks` / `.keystore` 格式证书，需先转换为 **PKCS12 (`.p12`)** 格式：

- **Windows 一键转换**：将服务端的 `.keystore` 或 `.jks` 文件拖放到根目录 `convert_keystore_to_p12.bat` 上，或运行后输入路径与密码，即可在同目录生成 `*_android.p12`。
- **命令行转换（Windows / macOS / Linux 通用）**：
  ```bash
  keytool -J-Dkeystore.pkcs12.legacy -importkeystore \
    -srckeystore server.keystore \
    -srcstorepass changeit \
    -destkeystore client.p12 \
    -deststoretype PKCS12 \
    -deststorepass changeit \
    -noprompt
  ```
- 将生成的 `.p12` 文件拷贝到手机或平板中。

### 第二步：添加并测试代理节点（「节点」页）

1. 切换到 **「节点」** 页面，点击 **「添加代理节点」**（或右下角 `+` 悬浮按钮）。
2. 按需填写以下信息：
   - **节点名称**：自定义显示名称（如“家中节点”）。
   - **服务端通信协议**：
     - **mTLS 加密隧道**（默认端口 `8443`）：
       - 点击 **「导入客户端证书 (.p12 / .pfx / .bks)」** 选择转换好的证书文件。
       - 输入 **证书密码**（默认通常为 `changeit`）。
       - 如服务端证书与客户端证书不在同一证书库中，可额外点击 **「可选：单独导入服务端 CA 证书 (.crt/.cer/.pem)」**；测试自签名环境也可打开 **「允许自签名服务端证书」** 开关。
     - **SOCKS5**（默认端口 `1080`）或 **HTTP / HTTPS**（默认端口 `8080`）：
       - 按需填写用户名与密码（服务端无认证时留空）。
   - **服务器 IP 或域名**：填写服务端公网地址、域名或局域网 IP（内置快捷填充按钮：`10.0.2.2` 用于 Android 模拟器访问宿主机，`192.168.x` 用于局域网节点）。
   - **端口**：填写服务端监听端口。
3. 点击 **保存** 后，卡片会自动高亮选中为当前节点；可点击卡片上的 **测速** 按钮检测握手延迟与连通性。

### 第三步：连接代理与查看运行状态（「代理」页）

1. 切换到 **「代理」** 页面，确认“当前服务节点”为你选中的节点。
2. 点击中央圆形状态球（或切换状态卡片）启动代理隧道，首次使用需同意系统 VPN 授权。
3. 连接成功后，仪表盘实时展示：
   - **连接时长**、**当前 DNS 服务**、**上传/下载实时速率**、**累计上下行流量**、**当前活跃 TCP 连接数与总连接数**。
   - 快捷开关：**「启动 APP 自动连接」**（开启后下次打开应用自动建立隧道）。
   - **最近日志 / 快捷入口**：快速跳转至节点、分流与日志详情。

### 第四步：智能分流与规则管理（「分流」页）

**「分流」** 页面分为 3 个子标签：**分流规则**、**实时探测**、**默认策略**。

#### 1. 默认策略设置（「默认策略」标签）
- **智能探测（推荐，默认）**：首次连接先测本地直连；本地不可达则自动切换服务端转发并锁定该目标及同主域名；本地与远端均不可达时不写入错误规则，下次访问继续重试。
- **默认通过服务端转发**：未命中任何规则的流量一律走远端服务端。
- **默认使用本地网络**：仅明确匹配到“远程转发”规则的流量走服务端，其余全部直连。

#### 2. 分流规则语法与匹配优先级（「分流规则」标签）
点击右上角 **「新增」** 可手动添加规则，支持以下格式（自动去除 `http://`、`https://` 前缀与路径）：

| 规则类型 | 示例 | 说明 |
| --- | --- | --- |
| **站点 + 端口** | `example.com:443`、`1.2.3.4:8080` | 精确匹配指定主机与端口（自动探测生成规则默认带端口） |
| **精确域名** | `api.github.com` | 仅匹配该域名（不限端口） |
| **泛域名** | `*.openai.com` | 匹配 `openai.com` 及其所有子域名 |
| **单 IP** | `223.5.5.5` | 精确匹配指定 IPv4 地址 |
| **CIDR 网段** | `192.168.10.0/24` | 匹配该 IPv4 子网范围 |

**匹配优先级**：
- **手动规则（及已锁定的远程规则）优先于自动探测生成的本地直连规则**。
- 同级别下：带端口规则 > 精确域名 > 单 IP > 泛域名 > CIDR 网段。

#### 3. 规则快捷操作与缓存清理
- **单条规则卡片**：
  - 右上角开关可临时启用/禁用该规则。
  - 下方操作标签可一键切换：**强制转发** / **强制本地** / **重测**。
  - 支持单条编辑或删除。
- **搜索与分页**：支持按域名、IP、端口或备注关键词搜索，按「全部 / 远程转发 / 本地直连 / 智能探测」筛选，底部支持翻页与每页条数切换（10 / 20 / 50 条）。
- **「清空自动」**：仅清理“本地直连 / 待重测”类自动探测缓存，**绝不会删除手动规则和已锁定的强制远程转发规则**。

#### 4. 实时探测记录（「实时探测」标签）
- 实时记录近期访问目标的解析 IP、端口、命中次数与最终路由结果（如 `探测 · 本地可达`、`探测 · 切换远程`、`规则 · 远程转发` 等）。
- 可点击某条记录右侧按钮，直接将其一键设为远程转发或本地直连；点击 **「重测缓存」** 可重置自动直连缓存以便重新测速。

### 第五步：报文日志与高级网络参数（「日志」页）

- **报文与握手日志**：
  - 实时输出 TUN 启动、DNS 查询与回落、分流探测过程、mTLS 握手/心跳及异常告警。
  - 支持按 **全部 / 协议 / 警告/错误** 过滤，或点击右上角图标一键清空日志。
- **自动连接与网络参数**（手机端在顶部切换「代理与路由规则」标签，宽屏端位于左侧面板）：
  - **启动 APP 自动连接**：打开应用后自动连接当前节点。
  - **设备开机自动代理**：系统开机广播触发后自动恢复 VPN 代理（需已提前授予过系统 VPN 权限）。
  - **绕过局域网地址 (LAN Bypass)**：在“默认通过服务端转发”等全局场景下，让 `192.168.x.x` / `10.x.x.x` / `172.16.x.x` 等内网段直连本地网络。
  - **TUN MTU 帧大小**：可在 `1500`、`1420`、`1280` 间切换（网络出现丢包或分片异常时可调小至 `1420` 或 `1280`）。

---

## 常见问题排查

1. **导入证书提示不支持 JKS 格式？**
   - Android 原生 `KeyStore` 不直接支持 Java 的 `.jks` / `.keystore`。请使用根目录 `convert_keystore_to_p12.bat` 或 `keytool` 转为 `.p12` 后再导入。
2. **mTLS 节点连接报证书验证失败 / 握手异常？**
   - 检查客户端 `.p12` 密码是否正确；
   - 若服务端证书非客户端同一证书库签发，请单独导入服务端 CA 证书，或开启节点配置中的 **「允许自签名服务端证书」**。
3. **节点配置好但点击测速 / 连接超时？**
   - 确认服务端已启动且防火墙放行了对应端口；
   - 手机连接电脑本地服务端时，请确保处于同一局域网并填写电脑的局域网 IP（如 `192.168.x.x`），不可填写 `127.0.0.1`（Android 模拟器调试电脑服务端请使用 `10.0.2.2`）。
4. **访问部分站点明明同主域名已走代理，为何某个子域名之前测出是本地直连？**
   - 如遇到早期版本遗留的自动规则，只要同一主域名下任一规则为“强制远程转发”，新版会在读取配置、新增/启用规则以及路由匹配时自动将同主域名下所有自动规则升级为强制远程转发；如曾被你手动点击过“强制本地”，则需手动改回“强制转发”或“重测”。
