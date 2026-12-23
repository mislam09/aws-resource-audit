FROM python:3.13-slim AS build
RUN pip install --no-cache-dir --root-user-action=ignore uv==0.14.0
ENV UV_PROJECT_ENVIRONMENT=/opt/audit UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE ./
COPY src src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim
RUN useradd --uid 10001 --create-home audit
COPY --from=build /opt/audit /opt/audit
ENV PATH=/opt/audit/bin:$PATH HOME=/home/audit
USER 10001
WORKDIR /work
ENTRYPOINT ["aws-resource-audit"]
