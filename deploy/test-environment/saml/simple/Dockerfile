FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache php84 php84-ctype php84-dom php84-fileinfo php84-iconv php84-intl \
    php84-mbstring php84-openssl php84-session php84-simplexml php84-sodium \
    php84-tokenizer php84-xml php84-xmlreader php84-xmlwriter php84-zlib
WORKDIR /app
ADD --checksum=sha256:b99ae702f1af5b0645e13ddecf11e7e9954e24988d30c4e34014327d81e55dc3 \
    https://github.com/simplesamlphp/simplesamlphp/releases/download/v2.5.6/simplesamlphp-2.5.6-full.tar.gz /tmp/simple.tar.gz
RUN tar -xzf /tmp/simple.tar.gz --strip-components=1 && rm /tmp/simple.tar.gz
COPY config.php authsources.php config/
COPY saml20-idp-remote.php saml20-idp-hosted.php saml20-sp-remote.php metadata/
COPY books.php reader.php public/
USER nobody
CMD ["php84", "-S", "0.0.0.0:8080", "-t", "public"]
