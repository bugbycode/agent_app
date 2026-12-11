@echo off
setlocal
chcp 65001 >nul

echo ==================================================
echo   Netty JKS (.keystore) 转 Android PKCS12 (.p12) 工具
echo ==================================================
echo.

set "SRC_KEYSTORE=%~1"
if "%SRC_KEYSTORE%"=="" (
    set /p "SRC_KEYSTORE=请拖入或输入服务端 .keystore / .jks 文件路径: "
)
set "SRC_KEYSTORE=%SRC_KEYSTORE:"=%"

if not exist "%SRC_KEYSTORE%" (
    echo [错误] 找不到文件: "%SRC_KEYSTORE%"
    pause
    exit /b 1
)

set /p "STORE_PASS=请输入原证书密码 (直接回车默认 changeit): "
if "%STORE_PASS%"=="" set "STORE_PASS=changeit"

for %%F in ("%SRC_KEYSTORE%") do set "OUT_P12=%%~dpnF_android.p12"

echo.
echo [信息] 正在转换为 Android 兼容 PKCS12 格式: "%OUT_P12%"
keytool -J-Dkeystore.pkcs12.legacy -importkeystore -srckeystore "%SRC_KEYSTORE%" -srcstorepass "%STORE_PASS%" -destkeystore "%OUT_P12%" -deststoretype PKCS12 -deststorepass "%STORE_PASS%" -noprompt

if errorlevel 1 (
    echo.
    echo [错误] 转换失败，请检查 JDK keytool 是否在 PATH 中以及密码是否正确。
) else (
    echo.
    echo ==================================================
    echo   转换成功！
    echo   输出文件: %OUT_P12%
    echo   请将此 .p12 文件传到华为平板并在 NetRelay 中导入即可。
    echo ==================================================
)

pause
