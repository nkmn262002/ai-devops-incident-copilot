
pipeline {

    agent any

    options {
        disableConcurrentBuilds()
        timestamps()
    }

    stages {

        stage('Checkout') {
            steps {
                echo 'Downloading source code from GitHub'
                checkout scm
            }
        }

        stage('Validate Python') {
            steps {
                echo 'Checking Python syntax'

                sh 'python3 -m compileall -q app/'
            }
        }

        stage('Docker Build') {
            steps {
                echo 'Building Incident Copilot image'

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
    }

    post {

        success {
            echo 'Pipeline completed successfully'
        }

        failure {
            echo 'Pipeline failed. Check console output.'
        }
    }
}
