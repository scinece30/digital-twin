# SPDX-License-Identifier: Apache-2.0
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir numpy pandas scipy statsmodels scikit-learn matplotlib jupyterlab
RUN useradd --uid 10001 --create-home analyst
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/work/packages
CMD ["sleep", "infinity"]
