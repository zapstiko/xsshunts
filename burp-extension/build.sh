#!/bin/sh
# Build the XSSHuntS Burp Suite extension (Java, Montoya API).
#
# Requirements: JDK 17+ (javac, jar).
# Dependencies are downloaded from Maven Central on first run and cached in libs/.
set -e
cd "$(dirname "$0")"

API_VERSION=2025.5
GSON_VERSION=2.10.1
OUT_JAR=xsshunts-burp-extension-1.5.2.jar

mkdir -p libs build
if [ ! -f "libs/montoya-api-${API_VERSION}.jar" ]; then
    echo "downloading montoya-api ${API_VERSION}..."
    curl -sL -o "libs/montoya-api-${API_VERSION}.jar" \
        "https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${API_VERSION}/montoya-api-${API_VERSION}.jar"
fi
if [ ! -f "libs/gson-${GSON_VERSION}.jar" ]; then
    echo "downloading gson ${GSON_VERSION}..."
    curl -sL -o "libs/gson-${GSON_VERSION}.jar" \
        "https://repo1.maven.org/maven2/com/google/code/gson/gson/${GSON_VERSION}/gson-${GSON_VERSION}.jar"
fi

echo "compiling..."
rm -rf build
find src -name '*.java' > build.sources.txt
javac --release 17 -cp "libs/montoya-api-${API_VERSION}.jar:libs/gson-${GSON_VERSION}.jar" -d build @build.sources.txt
rm build.sources.txt

# resources (embedded JSONP gadget DB)
mkdir -p build/com/xsshunts/burp/jsonp
cp src/com/xsshunts/burp/jsonp/jsonp_gadgets.tsv build/com/xsshunts/burp/jsonp/jsonp_gadgets.tsv

# shade gson into the extension jar (Burp loads a single jar)
(cd build && unzip -qo "../libs/gson-${GSON_VERSION}.jar" -x "module-info.class" "META-INF/*")

cat > manifest.txt <<EOF
Implementation-Title: XSSHuntS Burp Suite Extension
Implementation-Version: 1.5.2
Main-Class: com.xsshunts.burp.XSSHuntSBurpExtension
EOF

jar cfm "${OUT_JAR}" manifest.txt -C build .
rm manifest.txt
echo "built ${OUT_JAR}"
