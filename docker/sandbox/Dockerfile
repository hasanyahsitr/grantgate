FROM debian:bookworm-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        jq \
    && rm -rf /var/lib/apt/lists/*

# Non-root kullanıcı; host ~/.ssh, ~/.gitconfig, ~/.config/gh ve ~/.git-credentials bağlanmaz.
RUN groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/sandbox --shell /bin/bash sandbox \
    && mkdir -p /workspace \
    && chown -R sandbox:sandbox /workspace /home/sandbox

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY check-isolation.sh /usr/local/bin/check-isolation.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/check-isolation.sh

USER sandbox
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["/bin/bash"]
