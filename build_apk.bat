@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul

cd /d "%~dp0"
echo ==================================================
echo   NetRelay Android APK Windows 一键构建脚本
echo ==================================================
echo.

rem 1. 检查 Java 环境 (推荐 JDK 17+)
if defined JAVA_HOME (
    set "JAVA_EXE=%JAVA_HOME%\bin\java.exe"
) else (
    set "JAVA_EXE=java"
)

"%JAVA_EXE%" -version >nul 2>&1
if errorlevel 1 (
    echo [错误] 未检测到 Java 环境，请安装 JDK 17 或更高版本并配置 JAVA_HOME 或 PATH。
    pause
    exit /b 1
)

rem 2. 自动检测 Android SDK 路径
if not defined ANDROID_HOME (
    if defined ANDROID_SDK_ROOT (
        set "ANDROID_HOME=%ANDROID_SDK_ROOT%"
    ) else if exist "%LOCALAPPDATA%\Android\Sdk" (
        set "ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk"
    ) else if exist "C:\Android\Sdk" (
        set "ANDROID_HOME=C:\Android\Sdk"
    )
)

if not defined ANDROID_HOME (
    echo [错误] 未找到 Android SDK。
    echo 请先安装 Android Studio（会自动安装 SDK），或手动设置 ANDROID_HOME 环境变量。
    pause
    exit /b 1
)

set "ANDROID_SDK_ROOT=%ANDROID_HOME%"
echo [信息] 使用 Android SDK: %ANDROID_HOME%

rem 3. 确保 debug.keystore 存在（从 debug.keystore.base64 还原或自动生成）
if not exist "%~dp0debug.keystore" (
    if exist "%~dp0debug.keystore.base64" (
        echo [信息] 正在从 debug.keystore.base64 还原签名文件...
        certutil -decode -f "%~dp0debug.keystore.base64" "%~dp0debug.keystore" >nul 2>&1
    )
)

if not exist "%~dp0debug.keystore" (
    echo [信息] 正在生成默认调试签名 debug.keystore...
    keytool -genkeypair -v -keystore "%~dp0debug.keystore" -storepass android -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US"
)

rem 4. 优先使用本机已安装的 gradle，未检测到时再回退到 gradlew.bat
where gradle >nul 2>&1
if %errorlevel% equ 0 (
    echo [信息] 检测到本机已安装 Gradle，直接使用本地 gradle 编译 NetRelay APK...
    echo.
    call gradle :app:assembleDebug
) else (
    echo [信息] 未检测到全局 gradle 命令，使用 gradlew.bat 编译 NetRelay APK...
    echo.
    call "%~dp0gradlew.bat" :app:assembleDebug
)
if errorlevel 1 (
    echo.
    echo [错误] 构建失败，请检查上方错误信息。
    pause
    exit /b 1
)

set "APK_SRC=%~dp0app\build\outputs\apk\debug\app-debug.apk"
set "APK_DEST=%~dp0NetRelay-debug.apk"

if exist "%APK_SRC%" (
    copy /Y "%APK_SRC%" "%APK_DEST%" >nul
    echo.
    echo ==================================================
    echo   构建成功！
    echo   安装包位置: %APK_DEST%
    echo   可直接复制到华为平板或手机安装使用。
    echo ==================================================
) else (
    echo [警告] 编译完成，但未在预期路径找到 app-debug.apk。
)

pause
