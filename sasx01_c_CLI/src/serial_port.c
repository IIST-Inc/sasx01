/*
 * Copyright (c) 2026 IIST Inc. All rights reserved.
 *
 * This software is the proprietary intellectual property of IIST Inc.
 *
 * Access to this source code is granted only to authorized recipients under
 * explicit agreement with IIST Inc.
 *
 * You may:
 * - Use this software internally for evaluation and integration with IIST
 *   products
 *
 * You may NOT:
 * - Copy, distribute, publish, or disclose this software to any third party
 * - Use this software for commercial purposes without a valid commercial
 *   license from IIST Inc.
 * - Modify or adapt this software for the purpose of creating competing
 *   products or services
 * - Use this software with non-IIST hardware or platforms
 *
 * Any unauthorized use is strictly prohibited.
 *
 * This software is provided "as is", without warranty of any kind.
 *
 * Contact IIST Inc. for licensing and commercial use.
 */

#include "serial_port.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

struct SerialPort {
    int fd;
    double timeout;
};

static speed_t baud_to_flag(int baud) {
    switch (baud) {
        case 9600:
            return B9600;
        case 19200:
            return B19200;
        case 38400:
            return B38400;
        case 57600:
            return B57600;
        case 115200:
            return B115200;
        case 230400:
            return B230400;
        case 460800:
            return B460800;
        case 921600:
            return B921600;
        default:
            return B115200;
    }
}

SerialPort *serial_port_open(const char *path, int baudrate, double timeout) {
    if (!path) {
        return NULL;
    }
    int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        perror("open serial");
        return NULL;
    }
    struct termios tty;
    memset(&tty, 0, sizeof(tty));
    if (tcgetattr(fd, &tty) != 0) {
        perror("tcgetattr");
        close(fd);
        return NULL;
    }
    cfsetispeed(&tty, baud_to_flag(baudrate));
    cfsetospeed(&tty, baud_to_flag(baudrate));
    tty.c_cflag = (tty.c_cflag & ~CSIZE) | CS8;
    tty.c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    tty.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    tty.c_oflag &= ~OPOST;
    tty.c_cc[VMIN] = 0;
    tty.c_cc[VTIME] = 0;
    tty.c_cflag |= (CLOCAL | CREAD);
    tty.c_cflag &= ~(PARENB | PARODD | CSTOPB);
#ifdef CRTSCTS
    tty.c_cflag &= ~CRTSCTS;
#endif

    if (tcsetattr(fd, TCSANOW, &tty) != 0) {
        perror("tcsetattr");
        close(fd);
        return NULL;
    }
    SerialPort *port = calloc(1, sizeof(*port));
    if (!port) {
        close(fd);
        return NULL;
    }
    port->fd = fd;
    port->timeout = timeout;
    tcflush(fd, TCIOFLUSH);
    return port;
}

void serial_port_close(SerialPort *port) {
    if (!port) {
        return;
    }
    if (port->fd >= 0) {
        close(port->fd);
    }
    free(port);
}

ssize_t serial_port_write(SerialPort *port, const uint8_t *buf, size_t len) {
    if (!port || port->fd < 0) {
        return -1;
    }
    ssize_t written = write(port->fd, buf, len);
    if (written < 0 && errno == EAGAIN) {
        return 0;
    }
    return written;
}

ssize_t serial_port_read(SerialPort *port, uint8_t *buf, size_t len) {
    if (!port || port->fd < 0) {
        return -1;
    }
    ssize_t rd = read(port->fd, buf, len);
    if (rd < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return 0;
    }
    return rd;
}

int serial_port_fd(const SerialPort *port) {
    return port ? port->fd : -1;
}

void serial_port_flush(SerialPort *port) {
    if (!port || port->fd < 0) {
        return;
    }
    tcflush(port->fd, TCIOFLUSH);
}
