ARG BASE_IMAGE=python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
FROM ${BASE_IMAGE} AS dependencies
COPY requirements.txt /tmp/requirements.txt
COPY wheelhouse /wheelhouse
RUN pip install --no-cache-dir --no-index --find-links=/wheelhouse --require-hashes -r /tmp/requirements.txt
FROM ${BASE_IMAGE}
COPY --from=dependencies /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY requirements.txt /tmp/requirements.txt
WORKDIR /lab
COPY lab /lab
CMD ["python", "lab.py"]
