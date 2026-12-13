FROM eclipse-temurin:25-jdk-noble AS jdk
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive JAVA_HOME=/opt/java/openjdk GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PATH="/usr/local/bin:/opt/atlas-venv/bin:/opt/java/openjdk/bin:${PATH}"
COPY --from=jdk /opt/java/openjdk /opt/java/openjdk
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3.12 python3.12-venv ca-certificates curl unzip gcc util-linux libc6-dev p7zip-full libfreetype6 libfontconfig1 \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fL --retry 3 -o /tmp/ghidra.zip https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip \
    && echo '2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67  /tmp/ghidra.zip' | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt && mv /opt/ghidra_12.2_PUBLIC /opt/ghidra && rm /tmp/ghidra.zip
COPY scripts/install-arc /tmp/install-arc
RUN sh /tmp/install-arc
WORKDIR /opt/atlas-src
COPY pyproject.toml ./
RUN python3.12 -m venv /opt/atlas-venv && python -c "import subprocess, sys, tomllib; \
    p = tomllib.load(open('pyproject.toml', 'rb')); \
    subprocess.check_call([sys.executable, '-m', 'pip', 'install', '--no-cache-dir', \
    *p['build-system']['requires'], *p['project']['dependencies'], \
    *(pkg for group in ('replay','ghidra','test') for pkg in p['project']['optional-dependencies'][group])])"
# Passive, stdin/stdout-only reader for the hash-pinned EXM04B6Q transport.
RUN mkdir -p /opt/atlas-tools && curl -fsSL --retry 3 -o /opt/atlas-tools/samsung-magic.py https://raw.githubusercontent.com/chrivers/samsung-firmware-magic/df6463b95b9e9a892efd047fbf0a5790a30398a7/samsung-magic.py \
    && echo '82b98defccb6c73ab35c90d23ddb5d4839a48b849828032418f18686c0c49408  /opt/atlas-tools/samsung-magic.py' | sha256sum -c - \
    && pip install --no-cache-dir pycryptodome==3.23.0
COPY README.md LICENSE ./
COPY atlas_re ./atlas_re
RUN pip install --no-cache-dir --no-build-isolation --no-deps .
COPY scripts/container-cli /usr/local/bin/atlas-re
RUN chmod 755 /usr/local/bin/atlas-re
WORKDIR /repo
CMD ["sleep", "infinity"]
