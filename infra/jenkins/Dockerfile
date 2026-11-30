# Jenkins con Docker CLI + Python 3 (para Bandit, pip-audit, pytest)
FROM jenkins/jenkins:lts-jdk17
USER root
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-pip curl \
 && rm -rf /var/lib/apt/lists/*
RUN jenkins-plugin-cli --plugins \
    workflow-aggregator git github-branch-source pipeline-stage-view pipeline-graph-view \
    htmlpublisher junit timestamper credentials-binding
COPY init.groovy.d/ /usr/share/jenkins/ref/init.groovy.d/
ENV JAVA_OPTS="-Djenkins.install.runSetupWizard=false"
