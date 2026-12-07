FROM gcc:14 AS compile
WORKDIR /vendor
COPY algorithm.c .
RUN gcc -O2 -fPIC -shared -Wl,-z,relro,-z,now -o /libworkload.so algorithm.c
FROM scratch
COPY --from=compile /libworkload.so /libworkload.so
