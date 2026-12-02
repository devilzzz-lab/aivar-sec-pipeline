# SYNTHETIC TEST FIXTURE - intentionally insecure.
FROM ubuntu:latest
USER root
ENV AWS_SECRET_ACCESS_KEY=not-a-real-secret-value-0000000000000000
RUN apt-get update && apt-get install -y curl sudo
RUN curl -sSL https://example.com/install.sh | sh
ADD https://example.com/app.tar.gz /opt/app/
EXPOSE 22
CMD ["/bin/bash", "-c", "/opt/app/start.sh"]
