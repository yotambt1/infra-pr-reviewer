FROM ubuntu
ENV API_KEY=sk-live-123456
ADD https://example.com/tool.tar.gz /opt/
RUN curl -fsSL https://get.example.com/install.sh | sh
COPY . /app
CMD ["/app/run"]
