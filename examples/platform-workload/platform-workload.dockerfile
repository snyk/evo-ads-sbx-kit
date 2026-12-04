# syntax=docker/dockerfile:1
FROM docker.io/sbx/shell:1.1.0
USER agent
WORKDIR /home/agent
ENTRYPOINT ["bash"]
CMD ["-l"]
