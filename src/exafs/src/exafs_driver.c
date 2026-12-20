/*
 * Copyright (C) 2025 Benoit Baudaux
 *
 * This file is part of EXA.
 *
 * EXA is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundationt, either version 3 of the License, or (at your option) any later version.
 *
 * EXA is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with EXA. If not, sees <https://www.gnu.org/licenses/>.
 */

#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stropts.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysmacros.h>
#include <dirent.h>

#include <emscripten.h>

#include "msg.h"

#include "exafs.h"
#include "exafs_inode.h"
#include "exafs_io.h"

#include "exafs_local_dev.h"
#include "exafs_remote_dev.h"

#ifndef DEBUG
#define DEBUG 0
#endif

#if DEBUG
#else
#define emscripten_log(...)
#endif

#define EXAFS_VERSION "exafs v0.1.0"

#define EXAFS_PATH "/var/exafs.peer"
#define RESMGR_PATH "/var/resmgr.peer"

#define NB_EXAFS_MAX  16
#define NB_FD_MAX     128

#define CTL_DEV "exafs_ctl"

struct exafs_dev;

struct device_ops {

  int (*open)(struct exafs_dev * dev, const char *pathname, int flags, mode_t mode, pid_t pid);
  ssize_t (*read)(struct exafs_dev * dev, int fd, void * buf, size_t count);
  ssize_t (*write)(struct exafs_dev * dev, int fildes, const void * buf, size_t nbyte);
  int (*ioctl)(struct exafs_dev * dev, int fildes, int request, ... /* arg */);
  int (*close)(struct exafs_dev * dev, int fd);
  int (*stat)(struct exafs_dev * dev, const char * pathname, struct stat * stat);
  ssize_t (*getdents)(struct exafs_dev * dev, int fd, char * buf, ssize_t count);
  int (*seek)(struct exafs_dev * dev,int fd, int offset, int whence);
  int (*faccess)(struct exafs_dev * dev, const char * pathname, int amode, int flags);
  int (*unlink)(struct exafs_dev * dev, const char * path, int flags);
  int (*rename)(struct exafs_dev * dev, const char * oldpath, const char * newpath);
  int (*ftruncate)(struct exafs_dev * dev, int fd, int length);
  int (*mkdir)(struct exafs_dev * dev, const char * path, int mode);
  int (*rmdir)(struct exafs_dev * dev, const char * path);
};

struct exafs_dev {
  
  struct exafs_ctx exafs_ctx;
  struct exafs_cfg exafs_config;
  struct device_ops * ops;
  unsigned short minor;
  char name[128];
};

struct fd_entry {

  int fd;
  pid_t pid;
  unsigned short minor;
  char pathname[1024];
  int flags;
  unsigned short mode;
  uint32_t ino;
  uint64_t offset;
};

static struct exafs_cfg local_exafs_config = {

  .meta_log_size = META_LOG_SIZE,
  
  .init_repo = &exafs_local_init_repo,
  .clean_repo = &exafs_local_clean_repo,
  .read = &exafs_local_read,
  .read_range = &exafs_local_read_range,
  .read_set = &exafs_local_read_set,
  .write = &exafs_local_write,
  .write_range = &exafs_local_write_range,
  .write_rand = &exafs_local_write_rand,
  .delete = &exafs_local_delete,
  .delete_range = &exafs_local_delete_range,
  .delete_set = &exafs_local_delete_set,
};

static struct exafs_cfg remote_exafs_config = {

  .meta_log_size = META_LOG_SIZE,
  
  .init_repo = &exafs_remote_init_repo,
  .clean_repo = &exafs_remote_clean_repo,
  .read = &exafs_remote_read,
  .read_range = &exafs_remote_read_range,
  .read_set = &exafs_remote_read_set,
  .write = &exafs_remote_write,
  .write_range = &exafs_remote_write_range,
  .write_rand = &exafs_remote_write_rand,
  .delete = &exafs_remote_delete,
  .delete_range = &exafs_remote_delete_range,
  .delete_set = &exafs_remote_delete_set,
};

static char current_fs[128];

static unsigned short major;
static unsigned short minor = 0;

static int sock;

static struct exafs_dev devices[NB_EXAFS_MAX];

static int last_fd = 0;

static struct fd_entry fds[NB_FD_MAX];

int add_fd_entry(pid_t pid, unsigned short minor, const char * pathname, int flags, unsigned short mode, uint32_t ino) {

  emscripten_log(EM_LOG_CONSOLE, "exafs:add_fd_entry -> %d %d %s", pid, minor, pathname);
  
  for (int i = 0; i < NB_FD_MAX; ++i) {

    if (fds[i].fd < 0) {
      
      ++last_fd;

      fds[i].fd = last_fd;
      fds[i].pid = pid;
      fds[i].minor = minor;
      strcpy(fds[i].pathname, pathname);
      fds[i].flags = flags;
      fds[i].mode = mode;
      fds[i].ino = ino;
      fds[i].offset = 0;
      
      emscripten_log(EM_LOG_CONSOLE, "<-- exafs:add_fd_entry : remote_fd=%d", last_fd);

      return last_fd;
    }
  }

  return -ENOMEM;
}

int del_fd_entry(int index) {

  if (fds[index].fd >= 0) {

    fds[index].fd = -1;

    return 0;
  }

  return -1;
}

int find_fd_entry(int fd) {

  for (int i = 0; i < NB_FD_MAX; ++i) {

    if (fds[i].fd == fd) {

      return i;
    }
  }

  return -1;
}

static int exafs_errno(int _exafs_errno) {

  /*switch(lfs_errno) {
    
  case LFS_ERR_OK:
    return 0;
  case LFS_ERR_IO:
    return EIO;
  case LFS_ERR_CORRUPT:
    return EFAULT;
  case LFS_ERR_NOENT:
    return ENOENT;
  case LFS_ERR_EXIST:
    return EEXIST;
  case LFS_ERR_NOTDIR:
    return ENOTDIR;
  case LFS_ERR_ISDIR:
    return EISDIR;
  case LFS_ERR_NOTEMPTY:
    return ENOTEMPTY;
  case LFS_ERR_BADF:
    return EBADF;
  case LFS_ERR_FBIG:
    return EFBIG;
  case LFS_ERR_INVAL:
    return EINVAL;
  case LFS_ERR_NOSPC:
    return ENOSPC;
  case LFS_ERR_NOMEM:
    return ENOMEM;
  case LFS_ERR_NOATTR:
    return ENODATA;
  case LFS_ERR_NAMETOOLONG:
    return ENAMETOOLONG;
  default:
    return EFAULT;
    }*/

  return _exafs_errno;
}

static ssize_t exafs_driver_read(struct exafs_dev * dev, int fd, void * buf, size_t count) {

  int i = find_fd_entry(fd);

  if (i < 0) {
    return -EBADF;
  }

  if ((fds[i].flags & O_ACCMODE) == O_WRONLY) { // Not opened with read access
    return -EACCES;
  }
  
  ssize_t ret = exafs_read(&(dev->exafs_ctx), fds[i].ino, buf, count, fds[i].offset);

  if (ret > 0) {

    // Increment offset
  
    fds[i].offset += ret;
  }
  
  return ret;
}

static ssize_t exafs_driver_write(struct exafs_dev * dev, int fd, const void * buf, size_t count) {

  int i = find_fd_entry(fd);

  if (i < 0) {
    return -EBADF;
  }

  if ((fds[i].flags & O_ACCMODE) == 0) { // Not opened with write access
    return -EACCES;
  }

  ssize_t ret = exafs_write(&(dev->exafs_ctx), fds[i].ino, buf, count, fds[i].offset);
  
  if (ret < 0) {
    
    //ret = -exafs_errno(ret); // Negative value if error
  }
  else {
    
    // Increment offset
  
    fds[i].offset += ret;
  }

  return ret;
}

static int exafs_driver_ioctl(struct exafs_dev * dev, int fildes, int request, ... /* arg */) {

  return EINVAL;
}

static int exafs_driver_unlink(struct exafs_dev * dev, const char * path, int flags) {
  
  return exafs_unlink(&(dev->exafs_ctx), path);
}

static int exafs_driver_close(struct exafs_dev * dev, int fd) {

  int i = find_fd_entry(fd);

  if (i < 0) {
    return EBADF;
  }
  
  del_fd_entry(i);
  
  return 0;
}

static int exafs_driver_stat(struct exafs_dev * dev, const char * pathname, struct stat * stat) {

  emscripten_log(EM_LOG_CONSOLE,"exafs_driver: --> exafs_stat: %s", pathname);

  uint32_t ino = exafs_inode_find(&(dev->exafs_ctx), pathname);

  emscripten_log(EM_LOG_CONSOLE,"exafs_stat: found ino=%d", ino);
  
  if (!ino) {

    return ENOENT;
  }

  stat->st_dev = makedev(major, dev->minor);

  exafs_inode_stat(&(dev->exafs_ctx), ino, stat);

  emscripten_log(EM_LOG_CONSOLE,"exafs_driver: <-- exafs_stat: mode=%x size=%d", stat->st_mode, stat->st_size);
  
  return 0;
}

static int exafs_driver_open(struct exafs_dev * dev, const char * pathname, int flags, mode_t mode, pid_t pid) {

  emscripten_log(EM_LOG_CONSOLE,"exafs_driver: open: %d %d %s", flags, mode, pathname);

  int _errno;
  struct stat stat;

  uint32_t ino = exafs_inode_find(&(dev->exafs_ctx), pathname /*, flags & O_NOFOLLOW*/);

  if (ino) {

    struct stat stat;

    exafs_inode_stat(&(dev->exafs_ctx), ino, &stat);

    if ( (!(stat.st_mode & S_IFDIR)) && (flags & O_DIRECTORY)) {   // Error pathname is not a directory
	return -ENOTDIR;
    }

    if (flags & O_TRUNC) {

      exafs_ftruncate(&(dev->exafs_ctx), ino, 0);
    }

    int fd = add_fd_entry(pid, dev->minor, pathname, flags, mode, ino);

    if (flags & O_APPEND) {

      int i = find_fd_entry(fd);
      
      fds[i].offset = stat.st_size;
    }

    if (fd >= 0) {

      return fd;
    }
  }
  else if (flags & O_CREAT) {

    emscripten_log(EM_LOG_CONSOLE,"exafs_driver: create file");

    uint32_t mode2 = mode & ~S_IFMT; // Clear node type
    
    mode2 |= S_IFREG;
    
    // Create regular file
    uint32_t ino = exafs_mknod(&(dev->exafs_ctx), mode2, pathname);

    emscripten_log(EM_LOG_CONSOLE,"exafs_driver: file created -> ino=%d mode=%x", ino, mode2);
    
    if (ino) {

      int fd = add_fd_entry(pid, dev->minor, pathname, flags, mode2, ino);

      emscripten_log(EM_LOG_CONSOLE,"exafs_driver: file created -> fd=%d", fd);

      if (fd >= 0) {
      
	return fd;
      }
    }
  }

  return -ENOENT;
}

static ssize_t exafs_driver_getdents(struct exafs_dev * dev, int fd, char * buf, ssize_t count) {

  int i = find_fd_entry(fd);

  if (i < 0) {
    return -EBADF;
  }
  
  int res = 0;
  int len = 0;
  
  struct __dirent * dir_entry = (struct __dirent *)malloc(sizeof(struct __dirent)+PATHNAME_LEN_MAX);

  while (res >= 0) {
    
    res = exafs_dir_read(&(dev->exafs_ctx), fds[i].ino, dir_entry, fds[i].offset);

    emscripten_log(EM_LOG_CONSOLE, "exafs: exafs_dir_read -> res=%d", res);

    if (res >= 0) {
    
      struct __dirent * dirent_ptr = (struct __dirent *)(buf+len);

      if ((len+sizeof(struct __dirent)+strlen(dir_entry->d_name)) < count) {  // there is space for this entry

	dirent_ptr->d_ino = dir_entry->d_ino;
	
	strcpy(dirent_ptr->d_name, dir_entry->d_name);

	emscripten_log(EM_LOG_CONSOLE, "exafs_driver_getdents: ino=%d -> entry=%s", fds[i].ino, dirent_ptr->d_name);
	
	dirent_ptr->d_type = dir_entry->d_type;
	
	dirent_ptr->d_reclen = sizeof(struct __dirent) + strlen(dirent_ptr->d_name);
	
	len += dirent_ptr->d_reclen;
	
	dirent_ptr->d_off = len;

	fds[i].offset++;
      }
      else {
	
	res = -1;
      }
    }
    }

  free(dir_entry);
  
  return len;
}

static int exafs_driver_seek(struct exafs_dev * dev, int fd, int offset, int whence) {

  int i = find_fd_entry(fd);

  if (i < 0) {
    return -EBADF;
  }

  struct exafs_inode * inode = exafs_inode_find_by_id(&(dev->exafs_ctx), fds[i].ino);

  switch (whence) {

  case SEEK_SET:

    fds[i].offset = offset;
    break;

  case SEEK_CUR:

    fds[i].offset += offset;
    break;

  case SEEK_END:

    fds[i].offset = inode->size+offset;
    break;
  }  

  return fds[i].offset;
}

static int exafs_driver_faccess(struct exafs_dev * dev, const char * pathname, int amode, int flags) {

  struct stat stat;
  
  return exafs_driver_stat(dev, pathname, &stat);
}

static int exafs_driver_rename(struct exafs_dev * dev, const char * oldpath, const char * newpath) {
  
  return exafs_rename(&(dev->exafs_ctx), oldpath, newpath);
}

static int exafs_driver_ftruncate(struct exafs_dev * dev, int fd, int length) {

  int i = find_fd_entry(fd);

  if (i < 0) {
    return EBADF;
  }

  if ((fds[i].flags & O_ACCMODE) == 0) { // Not opened with write access
    return EACCES;
  }

  return exafs_ftruncate(&(dev->exafs_ctx), fds[i].ino, (uint64_t)length);
}

static int exafs_driver_mkdir(struct exafs_dev * dev, const char * path, int mode) {

  uint32_t ino = exafs_mkdir(&(dev->exafs_ctx), mode, path);

  if (!ino) {

    return EACCES;
  }

  return 0;
}

static int exafs_driver_rmdir(struct exafs_dev * dev, const char * path) {

  return exafs_rmdir(&(dev->exafs_ctx), path);
}

static struct device_ops exafs_ops = {

  .open = exafs_driver_open,
  .read = exafs_driver_read,
  .write = exafs_driver_write,
  .ioctl = exafs_driver_ioctl,
  .close = exafs_driver_close,
  .stat = exafs_driver_stat,
  .getdents = exafs_driver_getdents,
  .seek = exafs_driver_seek,
  .faccess = exafs_driver_faccess,
  .unlink = exafs_driver_unlink,
  .rename = exafs_driver_rename,
  .ftruncate = exafs_driver_ftruncate,
  .mkdir = exafs_driver_mkdir,
  .rmdir = exafs_driver_rmdir,
};

int register_device(unsigned short min, struct device_ops * dev_ops) {

  char buf2[1256];
  struct message * msg = (struct message *)&buf2[0];

  devices[min].ops = dev_ops;
  devices[min].minor = min;
  
  msg->msg_id = REGISTER_DEVICE;
  msg->_u.dev_msg.dev_type = FS_DEV;
  msg->_u.dev_msg.major = major;
  msg->_u.dev_msg.minor = min;

  memset(msg->_u.dev_msg.dev_name, 0, sizeof(msg->_u.dev_msg.dev_name));
  sprintf((char *)&msg->_u.dev_msg.dev_name[0], "exafs%d", msg->_u.dev_msg.minor);

  struct sockaddr_un resmgr_addr;
  memset(&resmgr_addr, 0, sizeof(resmgr_addr));
  resmgr_addr.sun_family = AF_UNIX;
  strcpy(resmgr_addr.sun_path, RESMGR_PATH);
  
  sendto(sock, buf2, 1256, 0, (struct sockaddr *) &resmgr_addr, sizeof(resmgr_addr));

  return 0;
}

struct exafs_dev * get_device(unsigned short minor) {

  return &devices[minor];
}

struct exafs_dev * get_device_from_fd(int fd) {

  int i = find_fd_entry(fd);

  if (i < 0)
    return NULL;
  
  return &devices[fds[i].minor];
}

static int exafs_ctl_open(struct exafs_dev * dev, const char * pathname, int flags, mode_t mode, pid_t pid) {

  emscripten_log(EM_LOG_CONSOLE, "exafs_ctl_open: %s", pathname);

  if (strcmp(pathname, "/dev/exafs_ctl") == 0) {

    int fd = add_fd_entry(pid, dev->minor, pathname, flags, mode, 0);

    if (fd >= 0)
      return fd;
  }
      
  int _errno = ENOMEM;
  
  return -_errno; // Negative value if error
}

static ssize_t exafs_ctl_read(struct exafs_dev * dev, int fd, void * buf, size_t count) {
  
  return 0;
}

#ifdef SECURE
static int create_master_key(char * view, char * password, char * key) {

  emscripten_log(EM_LOG_CONSOLE, "exafs: create_master_key %s %s", view, password);

  char salt[crypto_pwhash_SALTBYTES];

  extern int sodium_initialized;

  if (!sodium_initialized) {

    int res = sodium_init();

    if (res < 0) {
      return res;
    }
    
    sodium_initialized = 1;
  }

  for (int i=0; i < crypto_pwhash_SALTBYTES; i++) {

    salt[i] = (char) randombytes_random(); // libsodium needs to be initialized first
  }
  
  int res = crypto_pwhash(key, crypto_kdf_KEYBYTES, password, strlen(password), salt, crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE, crypto_pwhash_ALG_ARGON2ID13);
  
  emscripten_log(EM_LOG_CONSOLE, "remotefs: crypto_pwhash -> res=%d", res);
  
  if (res < 0) {
    return res;
  }

  if (strncmp(view, "__local__", 9) == 0) {
  
    res = store_local_salt(view, strlen(view), salt, crypto_pwhash_SALTBYTES);
  }
  else {
    
    res = store_remote_salt(view, strlen(view), salt, crypto_pwhash_SALTBYTES);
  }
  
  return res;
}

static int retrieve_master_key(char * view, char * password, char * key) {
  
  char salt[crypto_pwhash_SALTBYTES];

  extern int sodium_initialized;

  if (!sodium_initialized) {

    int res = sodium_init();

    if (res < 0) {
      return res;
    }
    
    sodium_initialized = 1;
  }

  int res = 0;

  if (strncmp(view, "__local__", 9) == 0) {
  
   res = get_local_salt(view, strlen(view), salt, crypto_pwhash_SALTBYTES);
  }
  else {

    res = get_remote_salt(view, strlen(view), salt, crypto_pwhash_SALTBYTES);
  }

  if (res < 0) {
    return res;
  }
  
  res = crypto_pwhash(key, crypto_kdf_KEYBYTES, password, strlen(password), salt, crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE, crypto_pwhash_ALG_ARGON2ID13);
  
  return res;
}
#endif // SECURE

static ssize_t exafs_ctl_write(struct exafs_dev * dev, int fd, const void * buf, size_t count) {
  
  emscripten_log(EM_LOG_CONSOLE, "exafs_ctl_write: (%d) %s", count, buf);
  
  if (strncmp(buf, "mkfs", 4) == 0) {

    char * fs = strchr(buf, ':');
    char * password = strrchr(buf, ':');

    if (password) {
      *password = 0; // For extracting view later 
      password++;
    }
    
    char * view = strrchr(buf, ':');

    if (fs && view && password) {

      fs++;
      strncpy(current_fs, fs, view-fs);
      current_fs[view-fs] = 0;

      view++;

      emscripten_log(EM_LOG_CONSOLE, "view: %s", view);
      emscripten_log(EM_LOG_CONSOLE, "password: %s", password);
      
      char * key = NULL;

#ifdef SECURE

      if (strlen(password) > 0) {

	key = malloc(crypto_kdf_KEYBYTES);
	create_master_key(view, password, key);
      }

#endif // SECURE

      struct exafs_ctx context;
      
      strcpy(context.name, current_fs);
      strcpy(context.view, view);
    
      int res = exafs_format(&context, (strncmp(view, "__local__", 9) == 0)?&local_exafs_config:&remote_exafs_config);

      emscripten_log(EM_LOG_CONSOLE, "exafs_format: res=%d", res);
      
      if (res == 0) {

	uint32_t ino = exafs_mkdir_at(&context, EXAFS_ROOT_INO, S_IRWXU, "mnt");
	
	if (ino > 0) {

	  if (exafs_mkdir_at(&context, ino, S_IRWXU, current_fs) == 0) {

	    res = -1;
	  }
	}	  
      }
#ifdef SECURE
      if (key) {
	free(key);
      }
#endif // SECURE
    }
  }
  else if (strncmp(buf, "mount", 5) == 0) {

    char * fs = strchr(buf, ':');
    char * password = strrchr(buf, ':');

    if (password) {
      *password = 0; // For extracting view later 
      password++;
    }
    
    char * view = strrchr(buf, ':');

    if (fs && view && password) {

      fs++;
      strncpy(current_fs, fs, view-fs);
      current_fs[view-fs] = 0;
      
      view++;

      minor++;
 
#ifdef SECURE  
      char * key = NULL;

      if (strlen(password) > 0) {

	key = malloc(crypto_kdf_KEYBYTES);
	retrieve_master_key(view, password, key);
      }
#endif // SECURE

      memcpy(&(devices[minor].exafs_config), (strncmp(view, "__local__", 9) == 0)?&local_exafs_config:&remote_exafs_config, sizeof(struct exafs_cfg));
  
      strcpy(devices[minor].name, current_fs);

      strcpy(devices[minor].exafs_ctx.name, current_fs);
      strcpy(devices[minor].exafs_ctx.view, view);
  
      int res = exafs_mount(&(devices[minor].exafs_ctx), &(devices[minor].exafs_config));

      emscripten_log(EM_LOG_CONSOLE, "exafs_mount: res=%d", res);

      if (res == 0) {

	register_device(minor, &exafs_ops);

	return count;
      }
      else {

#ifdef SECURE	

	if (key)
	  free(key);
#endif // SECURE

	minor--;
      }
      
    }
  }
  else if (strncmp(buf, "unmount", 7) == 0) {

    char * fs = strchr(buf, ':');

    if (!fs) {

      return -EINVAL;
    }

    fs++;

    emscripten_log(EM_LOG_CONSOLE, "exafs_driver: unmount %s", fs);

    int min = 0;
    
    for (min=0; min <= minor; min++) {
      
      if (strcmp(fs, devices[min].name) == 0) {

	break;
      }
    }

    emscripten_log(EM_LOG_CONSOLE, "exafs_driver: unmount %s -> min=%d", fs, min);

    if (min > minor) {

      return -EINVAL;
    }

    int res = exafs_unmount(&(devices[min].exafs_ctx));

    if (res < 0) {

      return -EINVAL;
    }

    char buf2[1256];
    struct message * msg = (struct message *)&buf2[0];
    
    struct sockaddr_un resmgr_addr;
    memset(&resmgr_addr, 0, sizeof(resmgr_addr));
    resmgr_addr.sun_family = AF_UNIX;
    strcpy(resmgr_addr.sun_path, RESMGR_PATH);

    msg->msg_id = UMOUNT;
    msg->_u.mount_msg.dev_type = FS_DEV;
    msg->_u.mount_msg.major = major;
    msg->_u.mount_msg.minor = min;

    memset(msg->_u.mount_msg.pathname, 0, sizeof(msg->_u.mount_msg.pathname));

    char mnt_path[1024];

    if (strcmp(devices[min].name, "home") == 0) {

      strcpy(mnt_path, "/home");
    }
    else {

      sprintf(mnt_path, "/mnt/%s", devices[min].name);
    }
	
    strcpy((char *)&msg->_u.mount_msg.pathname[0], mnt_path);
	
    sendto(sock, buf2, 1256, 0, (struct sockaddr *) &resmgr_addr, sizeof(resmgr_addr));
  }
  else if (strncmp(buf, "format", 6) == 0) {

    char * fs = strchr(buf, ':');

    if (!fs) {

      return -EINVAL;
    }

    fs++;

    emscripten_log(EM_LOG_CONSOLE, "exafs_driver: unmount %s", fs);

    int min = 0;
    
    for (min=0; min <= minor; min++) {
      
      if (strcmp(fs, devices[min].name) == 0) {

	break;
      }
    }

    emscripten_log(EM_LOG_CONSOLE, "exafs_driver: unmount %s -> min=%d", fs, min);

    if (min > minor) {

      return -EINVAL;
    }
    
    int res = exafs_format(&(devices[min].exafs_ctx), &(devices[min].exafs_config));

    if (res == 0) {

      char mnt_path[1024];
      
      if (strcmp(devices[min].name, "home") == 0) {

	if (exafs_mkdir_at(&(devices[min].exafs_ctx), EXAFS_ROOT_INO, S_IRWXU, "home") == 0) {
	  
	  res = -1;
	}
      }
      else {

	uint32_t ino = exafs_mkdir_at(&(devices[min].exafs_ctx), EXAFS_ROOT_INO, S_IRWXU, "mnt");

	if (ino > 0) {

	  if (exafs_mkdir_at(&(devices[min].exafs_ctx), ino, S_IRWXU, fs) == 0) {

	    res = -1;
	  }
	}
	else {

	  res = -1;
	}
	
      }
    }
    
    if (res < 0) {

      return -EINVAL;
    }
  }
  
  return count;
}

static int exafs_ctl_ioctl(struct exafs_dev * dev, int fildes, int request, ... /* arg */) {

  return EINVAL;
}

static int exafs_ctl_close(struct exafs_dev * dev, int fd) {

  emscripten_log(EM_LOG_CONSOLE, "exafs_ctl_close: %d", fd);
  
  return 0;
}

static struct device_ops exafs_ctl_ops = {

  .open = exafs_ctl_open,
  .read = exafs_ctl_read,
  .write = exafs_ctl_write,
  .ioctl = exafs_ctl_ioctl,
  .close = exafs_ctl_close,
  .stat = NULL,
  .getdents = NULL,
  .seek = NULL,
  .faccess = NULL,
  .unlink = NULL,
  .rename = NULL,
  .ftruncate = NULL,
  .mkdir = NULL,
};

int register_home() {
  
  emscripten_log(EM_LOG_CONSOLE, "exafs_driver: --> register_home");
  
  minor++;
  
  memcpy(&(devices[minor].exafs_config), &local_exafs_config, sizeof(struct exafs_cfg));
  
  strcpy(devices[minor].name, "home");

  strcpy(devices[minor].exafs_ctx.name, "__local__home");
  strcpy(devices[minor].exafs_ctx.view, "__local__home");
  
  //TOTEST: format each time
  int res = exafs_mount(&(devices[minor].exafs_ctx), &(devices[minor].exafs_config));
  //int res = -1;
  
  emscripten_log(EM_LOG_CONSOLE, "exafs: exafs_mount: res=%d", res);

  if (res < 0) {

    //TOTEST
    //return -1;
    
    res = exafs_format(&(devices[minor].exafs_ctx), &(devices[minor].exafs_config));

    emscripten_log(EM_LOG_CONSOLE, "register_home: exafs_format: res=%d", res);

    if (res == 0) {

      if (exafs_mkdir_at(&(devices[minor].exafs_ctx), EXAFS_ROOT_INO, S_IRWXU, "home") == 0) {

	res = -1;
      }
    }
    
    if (res < 0) {
      
      minor--;

      return -1;
    }
  }

  register_device(minor, &exafs_ops);

  return 0;
}

int main() {
  
  struct sockaddr_un local_addr, resmgr_addr, remote_addr;
  int bytes_rec;
  socklen_t len;
  char buf[1256];
  
  emscripten_log(EM_LOG_CONSOLE, "Starting " EXAFS_VERSION "...");

  for (int i = 0; i < NB_FD_MAX; ++i) {
    
    fds[i].fd = -1;
  }

  int fd = open("/dev/tty1", O_WRONLY | O_NOCTTY);
  
  if (fd >= 0)
    write(fd, "\n\r[" EXAFS_VERSION "]", strlen("\n\r[" EXAFS_VERSION "]")+1);

  close(fd);
  
  /* Create the server local socket */
  sock = socket (AF_UNIX, SOCK_DGRAM, 0);
  if (sock < 0) {
    return -1;
  }

  /* Bind server socket to LFS_PATH */
  memset(&local_addr, 0, sizeof(local_addr));
  local_addr.sun_family = AF_UNIX;
  strcpy(local_addr.sun_path, EXAFS_PATH);
  
  if (bind(sock, (struct sockaddr *) &local_addr, sizeof(struct sockaddr_un))) {
    
    return -1;
  }

  memset(&resmgr_addr, 0, sizeof(resmgr_addr));
  resmgr_addr.sun_family = AF_UNIX;
  strcpy(resmgr_addr.sun_path, RESMGR_PATH);

  struct message * msg = (struct message *)&buf[0];
  
  msg->msg_id = REGISTER_DRIVER;
  msg->_u.dev_msg.dev_type = FS_DEV;
  
  memset(msg->_u.dev_msg.dev_name, 0, sizeof(msg->_u.dev_msg.dev_name));
  
  strcpy((char *)&msg->_u.dev_msg.dev_name[0], "exafs");
  
  sendto(sock, buf, 1256, 0, (struct sockaddr *) &resmgr_addr, sizeof(resmgr_addr));

  while (1) {
    
    bytes_rec = recvfrom(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, &len);

    emscripten_log(EM_LOG_CONSOLE, "*** exafs: %d", msg->msg_id);
    
    if (msg->msg_id == (REGISTER_DRIVER|0x80)) {

      if (msg->_errno)
	continue;

      major = msg->_u.dev_msg.major;

      emscripten_log(EM_LOG_CONSOLE, "REGISTER_DRIVER successful: major=%d", major);

      devices[minor].ops = &exafs_ctl_ops;
      strcpy(devices[minor].name, CTL_DEV);
      
      msg->msg_id = REGISTER_DEVICE;
      msg->_u.dev_msg.minor = minor;

      memset(msg->_u.dev_msg.dev_name, 0, sizeof(msg->_u.dev_msg.dev_name));
      sprintf((char *)&msg->_u.dev_msg.dev_name[0], CTL_DEV);
      
      sendto(sock, buf, 1256, 0, (struct sockaddr *) &resmgr_addr, sizeof(resmgr_addr));
    }
    else if (msg->msg_id == (REGISTER_DEVICE|0x80)) {

      if (msg->_errno)
	continue;

      emscripten_log(EM_LOG_CONSOLE, "REGISTER_DEVICE successful: %d,%d,%d", msg->_u.dev_msg.dev_type, msg->_u.dev_msg.major, msg->_u.dev_msg.minor);

      if (msg->_u.dev_msg.minor == 0) { // exafs_ctl is registered

	// DO  NOT USE HOME FOR TESTING
	//register_home();
      }
      else if (msg->_u.dev_msg.minor > 0)
	{

	char mnt_path[256];

	// TODO temporary for keeping lfs at home
	/*if (msg->_u.dev_msg.minor == 1) {
	  strcpy(mnt_path, "/home");
	}
	else*/ {
	  sprintf(mnt_path, "/mnt/%s", current_fs);

	  mkdirat(AT_FDCWD, mnt_path, 0777);
	}

	msg->msg_id = MOUNT;
	msg->_u.mount_msg.dev_type = FS_DEV;
	msg->_u.mount_msg.major = major;
	msg->_u.mount_msg.minor = msg->_u.dev_msg.minor;

	memset(msg->_u.mount_msg.pathname, 0, sizeof(msg->_u.mount_msg.pathname));
	
	strcpy((char *)&msg->_u.mount_msg.pathname[0], mnt_path);
	
	sendto(sock, buf, 1256, 0, (struct sockaddr *) &resmgr_addr, sizeof(resmgr_addr));
      }
    }
    else if (msg->msg_id == (MOUNT|0x80)) {

      if (msg->_errno) {

	emscripten_log(EM_LOG_CONSOLE, "exafs device not mounted: %d,%d,%d", msg->_u.mount_msg.dev_type, msg->_u.mount_msg.major, msg->_u.mount_msg.minor);
	
	continue;
      }
      
      emscripten_log(EM_LOG_CONSOLE, "exafs device mounted successfully: %d,%d,%d", msg->_u.mount_msg.dev_type, msg->_u.mount_msg.major, msg->_u.mount_msg.minor);
    }
    else if (msg->msg_id == OPEN) {
      
      emscripten_log(EM_LOG_CONSOLE, "exafs_driver: OPEN from %d: minor=%d pathname=%s dirfd=%d", msg->pid, msg->_u.open_msg.minor, msg->_u.open_msg.pathname, msg->_u.open_msg.fd);
      
      int remote_fd = -ENOENT;

      if ( (msg->_u.open_msg.fd == 0) || ((msg->_u.open_msg.fd == AT_FDCWD)) ) { // open absolute

	struct exafs_dev * dev = get_device(msg->_u.open_msg.minor);

	remote_fd = dev->ops->open(dev, (const char *)(msg->_u.open_msg.pathname), msg->_u.open_msg.flags, msg->_u.open_msg.mode, msg->pid);

      }
      else { // open at dir

	int i = find_fd_entry(msg->_u.open_msg.fd);

	if (i >= 0) {

	  char path[1024];
	
	  strcpy(path, fds[i].pathname);

	  int l = strlen(path);

	  if (path[l-1] != '/') {

	    if ( (l > 1) && (path[l-1] == '.') && (path[l-2] == '/') ) {

	      path[l-1] = 0;
	    }
	    else {
	      strcat(path, "/");
	    }
	  }

	  strcat(path, msg->_u.open_msg.pathname);

	  msg->_u.open_msg.minor = fds[i].minor;

	  struct exafs_dev * dev = get_device(msg->_u.open_msg.minor);

	  remote_fd = dev->ops->open(dev, (const char *)path, msg->_u.open_msg.flags, msg->_u.open_msg.mode, msg->pid);
	}
      }

      emscripten_log(EM_LOG_CONSOLE, "exafs_driver: OPEN -> remote_fd=%d", remote_fd);

      if (remote_fd >= 0) {

	msg->_u.open_msg.remote_fd = remote_fd;
	msg->_errno = 0;
      }
      else {

	msg->_u.open_msg.remote_fd = -1;
	msg->_errno = -remote_fd; // to positive value
      }
      
      msg->msg_id |= 0x80;
      sendto(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == READ) {

      emscripten_log(EM_LOG_CONSOLE, "exafs: READ from %d: %d bytes", msg->pid, msg->_u.io_msg.len);

      struct message * reply = (struct message *) malloc(12+sizeof(struct io_message)+msg->_u.io_msg.len);

      reply->msg_id = READ|0x80;
      reply->pid = msg->pid;
      reply->_u.io_msg.fd = msg->_u.io_msg.fd;

      struct exafs_dev * dev = NULL;

      int i = find_fd_entry(msg->_u.io_msg.fd);

      if (i >= 0) {
        
	dev = get_device(fds[i].minor);
      }
      
      if (dev) {
	
	reply->_u.io_msg.len = dev->ops->read(dev, msg->_u.io_msg.fd, reply->_u.io_msg.buf, msg->_u.io_msg.len);

	if (reply->_u.io_msg.len >= 0) {
	  reply->_errno = 0;
	}
	else {
	  reply->_errno = -reply->_u.io_msg.len; // to positive value;
	  reply->_u.io_msg.len = 0;
	}

	emscripten_log(EM_LOG_CONSOLE, "READ: errno=%d %d bytes", reply->_errno, reply->_u.io_msg.len);
      }
      else {

	emscripten_log(EM_LOG_CONSOLE, "READ error: %d %d", msg->_u.io_msg.fd, fds[i].minor);
	reply->_errno = ENXIO;
      }
      
      sendto(sock, reply, 12+sizeof(struct message)+reply->_u.io_msg.len, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));

      free(reply);
    }
    else if (msg->msg_id == WRITE) {

      emscripten_log(EM_LOG_CONSOLE, "exafs_driver: WRITE from %d: fd=%d -> %d bytes", msg->pid, msg->_u.io_msg.fd, msg->_u.io_msg.len);

      char * buf2 = msg->_u.io_msg.buf;

      if (msg->_u.io_msg.len > (bytes_rec - 20)) {
	
	emscripten_log(EM_LOG_CONSOLE, "exafs_driver: WRITE need to read %d remaining bytes (%d read)", msg->_u.io_msg.len - (bytes_rec - 20), bytes_rec - 20);

	buf2 = (char *)malloc(msg->_u.io_msg.len);

	memcpy(buf2, msg->_u.io_msg.buf, bytes_rec - 20);

	int bytes_rec2 = recvfrom(sock, buf2+bytes_rec - 20, msg->_u.io_msg.len - (bytes_rec - 20), 0, (struct sockaddr *) &remote_addr, &len);
	
	emscripten_log(EM_LOG_CONSOLE, "exafs_driver: WRITE %d read", bytes_rec2);
      }
      
      struct exafs_dev * dev = NULL;

      int i = find_fd_entry(msg->_u.io_msg.fd);

      if (i >= 0) {

	dev = get_device(fds[i].minor);
      }
      
      if (dev) {
	
	msg->_u.io_msg.len = dev->ops->write(dev, msg->_u.io_msg.fd, buf2, msg->_u.io_msg.len);

	emscripten_log(EM_LOG_CONSOLE, "exafs_driver: WRITE -> %d bytes", msg->_u.io_msg.len);
	
	if (msg->_u.io_msg.len >= 0) {
	  msg->_errno = 0;
	}
	else {
	  msg->_errno = -msg->_u.io_msg.len; // to positive value;
	  msg->_u.io_msg.len = 0;
	}
      }
      else {

	msg->_errno = EBADF;
      }

      msg->msg_id |= 0x80;
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
      if (buf2 != msg->_u.io_msg.buf) {

	free(buf2);
      }
    }
    else if (msg->msg_id == IOCTL) {

      struct exafs_dev * dev = NULL;

      int i = find_fd_entry(msg->_u.ioctl_msg.fd);

      if (i >= 0) {
        
	dev = get_device(fds[i].minor);
      }
      
      if (dev) {
	
	msg->_errno = dev->ops->ioctl(dev, msg->_u.ioctl_msg.fd, msg->_u.ioctl_msg.op, msg->_u.ioctl_msg.len, msg->_u.ioctl_msg.buf);
      }
      else {

	msg->_errno = EBADF;
      }

      msg->msg_id |= 0x80;
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == CLOSE) {

      emscripten_log(EM_LOG_CONSOLE, "exafs: CLOSE -> fd=%d", msg->_u.close_msg.fd);

      struct exafs_dev * dev = NULL;

      int i = find_fd_entry(msg->_u.close_msg.fd);

      if (i >= 0) {
        
	dev = get_device(fds[i].minor);

	msg->_errno = dev->ops->close(dev, msg->_u.close_msg.fd);
      }
      else {

	msg->_errno = EBADF;
      }
      
      msg->msg_id |= 0x80;
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if ( (msg->msg_id == STAT) || (msg->msg_id == LSTAT) )  {
      
      emscripten_log(EM_LOG_CONSOLE, "exafs: STAT from %d: %s", msg->pid, msg->_u.stat_msg.pathname_or_buf);

      struct stat stat_buf;

      stat_buf.st_dev = makedev(msg->_u.stat_msg.major, msg->_u.stat_msg.minor);
      stat_buf.st_ino = (ino_t)&devices[msg->_u.stat_msg.minor];
      stat_buf.st_nlink = 1;	
      stat_buf.st_uid = 1;
      stat_buf.st_gid = 1;

      int _errno = 0;

      struct exafs_dev * dev = get_device(msg->_u.stat_msg.minor);

      if ((_errno=dev->ops->stat(dev, (const char *)(msg->_u.stat_msg.pathname_or_buf), &stat_buf)) == 0) {
	
	msg->_u.stat_msg.len = sizeof(struct stat);
	memcpy(msg->_u.stat_msg.pathname_or_buf, &stat_buf, sizeof(struct stat));
      }

      msg->_errno = _errno;

      msg->msg_id |= 0x80;
      sendto(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == GETDENTS) {

      emscripten_log(EM_LOG_CONSOLE, "exafs: GETDENTS from %d: fd=%d len=%d", msg->pid, msg->_u.getdents_msg.fd, msg->_u.getdents_msg.len);

      struct exafs_dev * dev = NULL;
      
      int i = find_fd_entry(msg->_u.getdents_msg.fd);

      if (i >= 0) {
        
	dev = get_device(fds[i].minor);
	
      }
      
      if (dev) {

	ssize_t count = (msg->_u.getdents_msg.len < 1024)?msg->_u.getdents_msg.len:1024;

	count = dev->ops->getdents(dev, msg->_u.getdents_msg.fd, (char *)(msg->_u.getdents_msg.buf), count);

	emscripten_log(EM_LOG_CONSOLE, "GETDENTS from %d: --> count=%d", msg->pid, count);

	if (count >= 0) {
	  
	  msg->_u.getdents_msg.len = count;
	  msg->_errno = 0;
	}
	else {

	  msg->_u.getdents_msg.len = 0;
	  msg->_errno = -count; // To positive value
	}
      }
      else {
	
	msg->_u.getdents_msg.len = 0;
	msg->_errno = EBADF;
      }

      msg->msg_id |= 0x80;

      sendto(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == CHDIR) {

      emscripten_log(EM_LOG_CONSOLE, "exafs_driver: CHDIR from %d", msg->pid);

      struct stat stat_buf;
      
      struct exafs_dev * dev = get_device(msg->_u.cwd2_msg.minor);

      msg->_errno = dev->ops->stat(dev, (const char *)(msg->_u.cwd2_msg.buf), &stat_buf);

      msg->msg_id |= 0x80;

      sendto(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == SEEK) {

      struct exafs_dev * dev = NULL;
      
      int i = find_fd_entry(msg->_u.seek_msg.fd);
      
      if (i >= 0) {
        
	dev = get_device(fds[i].minor);
      }
      
      if (dev) {

	msg->_u.seek_msg.offset = dev->ops->seek(dev, msg->_u.seek_msg.fd, msg->_u.seek_msg.offset, msg->_u.seek_msg.whence);
	
	if (msg->_u.seek_msg.offset < 0)
	  msg->_errno = -msg->_u.seek_msg.offset;
	else
	  msg->_errno = 0;

      }
      else {

	msg->_errno = EBADF;
      }

      msg->msg_id |= 0x80;

      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == FACCESSAT) {

      struct exafs_dev * dev = get_device(msg->_u.faccessat_msg.minor);

      msg->_errno = dev->ops->faccess(dev, (const char *)(msg->_u.faccessat_msg.pathname), msg->_u.faccessat_msg.amode, msg->_u.faccessat_msg.flags);

      msg->msg_id |= 0x80;
      sendto(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == FSTAT) {
      
      emscripten_log(EM_LOG_CONSOLE, "exafs: FSTAT from %d: %d", msg->pid, msg->_u.fstat_msg.fd);

      int i = find_fd_entry(msg->_u.fstat_msg.fd);

      if (i >= 0) {

	int min = fds[i].minor;

	struct stat * stat_buf = (struct stat * )msg->_u.fstat_msg.buf;

	int _errno = 0;
	
	struct exafs_dev * dev = get_device(min);

	if ((_errno=dev->ops->stat(dev, (const char *)fds[i].pathname, stat_buf)) == 0) {
	
	  msg->_u.fstat_msg.len = sizeof(struct stat);
	}
	
	msg->_errno = _errno;
      }
      else {

	msg->_errno = EBADF;
      }

      msg->msg_id |= 0x80;
      sendto(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));

    }
    else if (msg->msg_id == FSYNC) {
      
      emscripten_log(EM_LOG_CONSOLE, "exafs: FSYNC from %d: %d", msg->pid, msg->_u.fsync_msg.fd);
      
      msg->_errno = 0;
      msg->msg_id |= 0x80;
      
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));

    }
    else if (msg->msg_id == UNLINKAT) {

      struct exafs_dev * dev = get_device(msg->_u.unlinkat_msg.minor);

      msg->_errno = dev->ops->unlink(dev, (const char *)msg->_u.unlinkat_msg.path, msg->_u.unlinkat_msg.flags);

      msg->msg_id |= 0x80;
      
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == RENAMEAT) {

      // struct renameat_message is longer than 1256, read remaining bytes

      char * buf2 = malloc(12+sizeof(struct renameat_message));

      memmove(buf2, buf, bytes_rec);

      int rem_bytes_rec = recvfrom(sock, buf2+bytes_rec, 12+sizeof(struct renameat_message)-bytes_rec, 0, (struct sockaddr *) &remote_addr, &len);

      emscripten_log(EM_LOG_CONSOLE, "exafs_driver: RENAMEAT bytes_rec=%d rem=%d (%d)", bytes_rec, rem_bytes_rec, sizeof(struct renameat_message));

      struct message * msg2 = (struct message *)&buf2[0];

      emscripten_log(EM_LOG_CONSOLE, "exafs_driver: RENAMEAT from %d: (%d %d %d) %s %s", msg2->pid, msg2->_u.renameat_msg.type, msg2->_u.renameat_msg.major, msg2->_u.renameat_msg.minor, msg2->_u.renameat_msg.oldpath, msg2->_u.renameat_msg.newpath);
      
      struct exafs_dev * dev = get_device(msg2->_u.renameat_msg.minor);
      
      msg2->_errno = dev->ops->rename(dev, (const char *)msg2->_u.renameat_msg.oldpath, (const char *)msg2->_u.renameat_msg.newpath);
      
      //emscripten_log(EM_LOG_CONSOLE, "localfs: RENAMEAT from %d: errno=%d", msg2->pid, msg2->_errno);

      msg2->msg_id |= 0x80;
      
      sendto(sock, buf2, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));

      free(buf2);
    }
    else if (msg->msg_id == FTRUNCATE) {

      emscripten_log(EM_LOG_CONSOLE, "exafs: FTRUNCATE from %d: fd=%d length=%d", msg->pid, msg->_u.ftruncate_msg.fd, msg->_u.ftruncate_msg.length);

      struct exafs_dev * dev = NULL;

      int i = find_fd_entry(msg->_u.ftruncate_msg.fd);

      if (i >= 0) {
        
	dev = get_device(fds[i].minor);
      }
      
      if (dev) {
      
	msg->_errno = dev->ops->ftruncate(dev, msg->_u.ftruncate_msg.fd, msg->_u.ftruncate_msg.length);
      }
      else {

	msg->_errno = EBADF;
      }
      
      msg->msg_id |= 0x80;
      
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    
    }
    else if (msg->msg_id == MKDIRAT) {
      
      emscripten_log(EM_LOG_CONSOLE, "exafs: MKDIRAT from %d: path=%s", msg->pid, msg->_u.mkdirat_msg.path);
      
      struct exafs_dev * dev = NULL;

      dev = get_device(msg->_u.mkdirat_msg.minor);
      
      if (dev) {
      
	msg->_errno = dev->ops->mkdir(dev, msg->_u.mkdirat_msg.path, msg->_u.mkdirat_msg.mode);
      }
      else {

	msg->_errno = EBADF;
      }
      
      msg->msg_id |= 0x80;
      
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == RMDIR) {

      emscripten_log(EM_LOG_CONSOLE, "exafs: RMDIR from %d: path=%s", msg->pid, msg->_u.rmdir_msg.path);
      
      struct exafs_dev * dev = NULL;

      dev = get_device(msg->_u.rmdir_msg.minor);
      
      if (dev) {
      
	msg->_errno = dev->ops->rmdir(dev, msg->_u.rmdir_msg.path);
      }
      else {

	msg->_errno = EBADF;
      }
      
      msg->msg_id |= 0x80;
      
      sendto(sock, buf, 256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
    }
    else if (msg->msg_id == FSTATAT) {

      emscripten_log(EM_LOG_CONSOLE, "exafs: FSTATAT from pid=%d: dirfd=%d %s", msg->pid, msg->_u.fstatat_msg.dirfd, msg->_u.fstatat_msg.pathname_or_buf);

      int i = find_fd_entry(msg->_u.fstatat_msg.dirfd);

      int _errno = ENOENT;
      
      if (i >= 0) {

	char path[1024];
	
	strcpy(path, fds[i].pathname);

	int l = strlen(path);

	if (path[l-1] != '/') {

	  if ( (l > 1) && (path[l-1] == '.') && (path[l-2] == '/') ) {

	    path[l-1] = 0;
	  }
	  else {
	    strcat(path, "/");
	  }
	}

	strcat(path, msg->_u.fstatat_msg.pathname_or_buf);

	emscripten_log(EM_LOG_CONSOLE, "FSTATAT: %s %s", fds[i].pathname, path);

	struct stat stat_buf;

	stat_buf.st_dev = makedev(major, fds[i].minor);
	stat_buf.st_ino = (ino_t)&devices[fds[i].minor];
	stat_buf.st_nlink = 1;	
	stat_buf.st_uid = 1;
	stat_buf.st_gid = 1;

	struct exafs_dev * dev = get_device(fds[i].minor);

	if ((_errno=dev->ops->stat(dev, (const char *)path, &stat_buf)) == 0) {
	
	  msg->_u.fstatat_msg.len = sizeof(struct stat);
	  memcpy(msg->_u.fstatat_msg.pathname_or_buf, &stat_buf, sizeof(struct stat));
	}
      }
      
      msg->_errno = _errno;
      
      msg->msg_id |= 0x80;
      sendto(sock, buf, 1256, 0, (struct sockaddr *) &remote_addr, sizeof(remote_addr));
      
    }
  }
  
  return 0;
}
