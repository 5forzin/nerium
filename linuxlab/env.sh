# Source this before working on the lab: java, Android SDK, PowerShell and lab-local Android state.
export LAB="$HOME/lab"
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
export ANDROID_HOME="$LAB/Android/Sdk"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_AVD_HOME="$LAB/android-avd"
export ANDROID_USER_HOME="$LAB/android-user"
export LAB_CACHE="$LAB/cache"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/cmake/3.22.1/bin:$LAB/tools/pwsh:$PATH"
