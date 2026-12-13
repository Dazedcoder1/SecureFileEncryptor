# Bouncy Castle: only the lightweight API is used, directly (no JCA provider).
# Keep its crypto classes whole so nothing it loads by name is stripped.
-keep class org.bouncycastle.crypto.** { *; }
-dontwarn org.bouncycastle.**
-dontwarn javax.naming.**
