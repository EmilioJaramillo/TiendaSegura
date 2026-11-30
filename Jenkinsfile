// =============================================================================
// TiendaSegura - Pipeline CI/CD con seguridad integrada (DevSecOps)
// OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3
//
// Etapas:  Checkout -> Build (deps) -> SAST -> Secretos -> SCA -> Pruebas
//          -> Build imagen -> Escaneo imagen -> Quality Gate -> Deploy
//          -> Smoke test -> DAST (OWASP ZAP) -> Quality Gate post-deploy
// Jenkins corre en Docker con acceso al Docker del host (/var/run/docker.sock)
// y conectado a la red "devsecops" (ver infra/docker-compose.yml).
// =============================================================================
pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '30'))
        timeout(time: 60, unit: 'MINUTES')
    }

    parameters {
        booleanParam(name: 'ENFORCE_SECURITY_GATE', defaultValue: false,
            description: 'Si está marcado, el pipeline se DETIENE ante hallazgos de severidad alta.')
        choice(name: 'ZAP_MODO', choices: ['full', 'baseline'],
            description: 'full = escaneo activo (SQLi, XSS...), baseline = solo pasivo (más rápido).')
    }

    environment {
        APP_NAME = 'tiendasegura'
        // Tag único por rama + build: las ramas de Dependabot no pisan la imagen de main
        IMAGE    = "tiendasegura:${(env.BRANCH_NAME ?: 'main').replaceAll('[^A-Za-z0-9_.-]', '-')}-${env.BUILD_NUMBER}"
        RED      = 'devsecops'
        TARGET   = 'http://tiendasegura:5000'
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
                sh '''
                    rm -rf reports && mkdir -p reports
                    echo "Build: $BUILD_NUMBER | Rama: ${BRANCH_NAME:-main}" >  reports/trazabilidad_commit.txt
                    git log -1 --pretty=format:"Commit: %H%nAutor: %an <%ae>%nFecha: %ad%nMensaje: %s%n" >> reports/trazabilidad_commit.txt
                    sha256sum app.py requirements.txt Dockerfile >> reports/trazabilidad_commit.txt
                    cat reports/trazabilidad_commit.txt
                '''
            }
        }

        stage('Build - Dependencias') {
            steps {
                sh '''
                    python3 -m venv .venv
                    . .venv/bin/activate
                    pip install -q --upgrade pip
                    pip install -q -r requirements.txt
                    pip install -q bandit pip-audit pytest detect-secrets
                    pip freeze > reports/sbom_pip_freeze.txt
                '''
            }
        }

        stage('Seguridad - SAST (Bandit)') {
            steps {
                sh '''
                    . .venv/bin/activate
                    bandit -r app.py -f json -o reports/bandit.json || true
                    bandit -r app.py -f html -o reports/bandit.html || true
                    bandit -r app.py -f txt  -o reports/bandit.txt  || true
                    cat reports/bandit.txt
                '''
            }
        }

        stage('Seguridad - Secretos (detect-secrets)') {
            steps {
                sh '''
                    . .venv/bin/activate
                    detect-secrets scan app.py requirements.txt Dockerfile > reports/secretos.json
                    python3 -c "import json;d=json.load(open('reports/secretos.json'));[print(f, s['type'], 'linea', s['line_number']) for f,l in d['results'].items() for s in l]"
                '''
            }
        }

        stage('Seguridad - SCA dependencias (pip-audit)') {
            steps {
                sh '''
                    . .venv/bin/activate
                    pip-audit -r requirements.txt --no-deps --disable-pip -f json -o reports/pip-audit.json || true
                    pip-audit -r requirements.txt --no-deps --disable-pip -f markdown -o reports/pip-audit.md || true
                    cat reports/pip-audit.md || true
                '''
            }
        }

        stage('Pruebas unitarias y de seguridad (pytest)') {
            steps {
                sh '''
                    . .venv/bin/activate
                    pytest tests -v --junitxml=reports/junit.xml || true
                '''
            }
            post {
                always { junit allowEmptyResults: true, testResults: 'reports/junit.xml' }
            }
        }

        stage('Build imagen Docker') {
            steps {
                sh '''
                    docker build \
                      --label git_commit=$GIT_COMMIT \
                      --label jenkins_build=$BUILD_NUMBER \
                      -t $IMAGE .
                    if [ "${BRANCH_NAME:-main}" = "main" ]; then docker tag $IMAGE tiendasegura:latest; fi
                    docker image inspect $IMAGE --format "Imagen: {{.Id}}" >> reports/trazabilidad_commit.txt
                '''
            }
        }

        stage('Seguridad - Escaneo de imagen (Trivy)') {
            steps {
                sh '''
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ \
                      aquasec/trivy:latest image --scanners vuln --severity HIGH,CRITICAL --no-progress \
                      --format json $IMAGE > reports/trivy.json || true
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ \
                      aquasec/trivy:latest image --scanners vuln --severity HIGH,CRITICAL --no-progress \
                      $IMAGE > reports/trivy.txt || true
                    tail -40 reports/trivy.txt || true
                '''
            }
        }

        stage('Quality Gate (pre-deploy)') {
            steps {
                sh 'python3 scripts/security_gate.py pre'
            }
        }

        stage('Deploy a producción') {
            when { anyOf { branch 'main'; expression { env.BRANCH_NAME == null } } }
            steps {
                sh '''
                    docker rm -f $APP_NAME || true
                    docker run -d --name $APP_NAME --network $RED -p 5000:5000 \
                      --restart unless-stopped --read-only --tmpfs /tmp \
                      --mount type=tmpfs,destination=/app/data,tmpfs-mode=1777 \
                      --cap-drop ALL --cap-add NET_RAW --security-opt no-new-privileges \
                      --memory 256m --pids-limit 100 \
                      -e SECRET_KEY=$(python3 -c "import secrets;print(secrets.token_hex(32))") \
                      -e ADMIN_PASSWORD=$(python3 -c "import secrets;print(secrets.token_urlsafe(16))") \
                      --label jenkins_build=$BUILD_NUMBER --label git_commit=$GIT_COMMIT \
                      $IMAGE
                    echo "Desplegado $IMAGE ($(date -u +%FT%TZ))" >> reports/trazabilidad_commit.txt
                '''
            }
        }

        stage('Smoke test') {
            when { anyOf { branch 'main'; expression { env.BRANCH_NAME == null } } }
            steps {
                sh '''
                    for i in $(seq 1 30); do
                      if curl -fsS $TARGET/health; then echo " -> App OK"; exit 0; fi
                      sleep 2
                    done
                    docker logs $APP_NAME | tail -30
                    exit 1
                '''
            }
        }

        stage('Seguridad - DAST (OWASP ZAP)') {
            when { anyOf { branch 'main'; expression { env.BRANCH_NAME == null } } }
            steps {
                sh '''
                    SCRIPT=zap-full-scan.py
                    [ "$ZAP_MODO" = "baseline" ] && SCRIPT=zap-baseline.py
                    docker rm -f zap-$BUILD_NUMBER 2>/dev/null || true
                    docker run --name zap-$BUILD_NUMBER --network $RED -u root zaproxy/zap-stable \
                      bash -c "mkdir -p /zap/wrk && $SCRIPT -t $TARGET -m 3 -T 25 -I \
                               -r zap_report.html -J zap_report.json -x zap_report.xml" || true
                    docker cp zap-$BUILD_NUMBER:/zap/wrk/zap_report.html reports/ || true
                    docker cp zap-$BUILD_NUMBER:/zap/wrk/zap_report.json reports/ || true
                    docker cp zap-$BUILD_NUMBER:/zap/wrk/zap_report.xml  reports/ || true
                    docker rm -f zap-$BUILD_NUMBER || true
                '''
            }
        }

        stage('Quality Gate (post-deploy)') {
            when { anyOf { branch 'main'; expression { env.BRANCH_NAME == null } } }
            steps {
                sh 'python3 scripts/security_gate.py post'
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            publishHTML(target: [reportDir: 'reports', reportFiles: 'zap_report.html',
                reportName: 'OWASP ZAP', allowMissing: true, alwaysLinkToLastBuild: true, keepAll: true])
            publishHTML(target: [reportDir: 'reports', reportFiles: 'bandit.html',
                reportName: 'Bandit SAST', allowMissing: true, alwaysLinkToLastBuild: true, keepAll: true])
        }
        success  { echo 'Pipeline OK: revisa reports/resumen_seguridad.md' }
        unstable { echo 'Pipeline INESTABLE: hay pruebas de seguridad fallidas (ver Test Result).' }
        failure  { echo 'Pipeline DETENIDO por el Quality Gate o por un error.' }
    }
}
