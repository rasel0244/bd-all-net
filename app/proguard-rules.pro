# Keep sshj + Compose runtime intact.
-keep class net.schmizz.** { *; }
-keep class org.slf4j.** { *; }
-dontwarn org.slf4j.**
-dontwarn org.bouncycastle.**
-dontwarn javax.naming.**
