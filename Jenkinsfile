
pipeline {

    agent any

    options {
        disableConcurrentBuilds()
        timestamps()
        skipDefaultCheckout(true)
    }

    triggers {
        pollSCM('H/2 * * * *')
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Validate Python') {
            steps {
                sh 'python3 -m compileall -q app/'
            }
        }

        stage('Docker Build') {
            steps {
                sh 'docker build -t incident-copilot:v1 .'
            }
        }

        stage('Image Verification') {
            steps {
                sh '''
                    docker run --rm incident-copilot:v1 \
                    python -c "from app.main_v2 import app; print(app.title)"
                '''
            }
        }

        stage('Security Scan') {
            steps {
                sh '''
                    docker run --rm \
                    -v /var/run/docker.sock:/var/run/docker.sock \
                    -v trivy-cache:/root/.cache/trivy \
                    aquasec/trivy:latest image \
                    --severity HIGH,CRITICAL \
                    --exit-code 0 \
                    incident-copilot:v1
                '''
            }
        }


        stage('Push to AWS ECR') {
            steps {
                sh '''
                    export AWS_REGION=eu-north-1

                    AWS_ACCOUNT_ID=$(aws sts get-caller-identity \
                    --query Account --output text)

                    ECR_REGISTRY=$AWS_ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com

                    aws ecr get-login-password --region $AWS_REGION | \
                    docker login --username AWS --password-stdin $ECR_REGISTRY

                    docker tag incident-copilot:v1 \
                    $ECR_REGISTRY/incident-copilot:$BUILD_NUMBER

                    docker tag incident-copilot:v1 \
                    $ECR_REGISTRY/incident-copilot:latest

                    docker push $ECR_REGISTRY/incident-copilot:$BUILD_NUMBER

                    docker push $ECR_REGISTRY/incident-copilot:latest
                '''
            }
        }


        stage('Deploy Application') {
            steps {
                sh '''
                    umask 077
                    cp /etc/incident-copilot/.env .env

                    docker compose -p incident-copilot \
                    up -d --no-build

                    docker compose -p incident-copilot ps
                '''
            }
        }

        stage('Health Check') {
            steps {
                sh '''
                    for i in $(seq 1 12); do
                        if curl -fsS http://localhost:8000/healthz; then
                            echo "Application is healthy"
                            exit 0
                        fi
                        sleep 5
                    done

                    echo "Health check failed"
                    exit 1
                '''
            }
        }
    }

    post {

        always {
            sh 'rm -f .env'
        }

        success {
            echo 'CI/CD pipeline completed successfully'
        }

        failure {
            echo 'Pipeline failed. Check console output.'
        }
    }
}
