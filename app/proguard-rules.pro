# KLDA release 混淆规则（R8）。
# 目标：混淆业务代码，但保留会被反射/框架按名字调用的入口。

# Shizuku：MainActivity 通过反射调用 Shizuku.newProcess，AIDL/Provider 也按类名加载。
-keep class rikka.shizuku.** { *; }
-keep class dev.rikka.shizuku.** { *; }
-dontwarn rikka.shizuku.**
-dontwarn dev.rikka.shizuku.**

# miuix Compose 组件库：保守起见保留类名，避免默认参数/资源查找被裁剪。
-keep class top.yukonga.miuix.** { *; }
-dontwarn top.yukonga.miuix.**

# 随包的纯 Java Ed25519 验签实现（系统 provider 缺失时的兜底）。
-keep class net.i2p.crypto.eddsa.** { *; }
# EdDSAEngine 里有一条 Android 上不存在的 JDK 专用分支；保留警告即可，
# 实际验签走 EdDSAPublicKey 分支，不会触碰这个类。
-dontwarn sun.security.x509.X509Key

# Compose 运行时按类名查找 Composable 单例。
-keepclassmembers class **$$ComposableSingletons* { *; }

# 保留注解与 Kotlin 元数据，避免 Compose/协程反射路径异常。
-keepattributes RuntimeVisibleAnnotations,RuntimeInvisibleAnnotations,AnnotationDefault
-keep class kotlin.Metadata { *; }
