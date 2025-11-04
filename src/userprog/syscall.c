#include "userprog/syscall.h"
#include <stdio.h>
#include <syscall-nr.h>
#include <string.h>
#include "userprog/process.h"
#include "userprog/pagedir.h"
#include "devices/shutdown.h"
#include "devices/input.h"
#include "filesys/filesys.h"
#include "filesys/file.h"
#include "threads/interrupt.h"
#include "threads/thread.h"
#include "threads/vaddr.h"
#include "threads/synch.h"
#include "threads/malloc.h"

static void syscall_handler (struct intr_frame *);
static void validate_user_ptr (const void *uaddr);
static void validate_user_string (const char *str);
static void validate_user_buffer (const void *buffer, unsigned size);
static int get_user (const uint8_t *uaddr);
static bool put_user (uint8_t *udst, uint8_t byte);

/* System call implementations. */
static void sys_halt (void);
static void sys_exit (int status);
static tid_t sys_exec (const char *cmd_line);
static int sys_wait (tid_t pid);
static bool sys_create (const char *file, unsigned initial_size);
static bool sys_remove (const char *file);
static int sys_open (const char *file);
static int sys_filesize (int fd);
static int sys_read (int fd, void *buffer, unsigned size);
static int sys_write (int fd, const void *buffer, unsigned size);
static void sys_seek (int fd, unsigned position);
static unsigned sys_tell (int fd);
static void sys_close (int fd);

/* File descriptor structure. */
struct file_descriptor
  {
    int fd;
    struct file *file;
    struct list_elem elem;
  };

/* Lock for file system operations. */
static struct lock filesys_lock;

void
syscall_init (void) 
{
  intr_register_int (0x30, 3, INTR_ON, syscall_handler, "syscall");
  lock_init (&filesys_lock);
}

static void
syscall_handler (struct intr_frame *f) 
{
  uint32_t *esp = f->esp;
  validate_user_ptr (esp);
  
  int syscall_number = *esp;
  
  switch (syscall_number)
    {
    case SYS_HALT:
      sys_halt ();
      break;
    case SYS_EXIT:
      validate_user_ptr (esp + 1);
      sys_exit (*(esp + 1));
      break;
    case SYS_EXEC:
      validate_user_ptr (esp + 1);
      validate_user_string ((char *) *(esp + 1));
      f->eax = sys_exec ((char *) *(esp + 1));
      break;
    case SYS_WAIT:
      validate_user_ptr (esp + 1);
      f->eax = sys_wait (*(esp + 1));
      break;
    case SYS_CREATE:
      validate_user_ptr (esp + 1);
      validate_user_ptr (esp + 2);
      validate_user_string ((char *) *(esp + 1));
      f->eax = sys_create ((char *) *(esp + 1), *(esp + 2));
      break;
    case SYS_REMOVE:
      validate_user_ptr (esp + 1);
      validate_user_string ((char *) *(esp + 1));
      f->eax = sys_remove ((char *) *(esp + 1));
      break;
    case SYS_OPEN:
      validate_user_ptr (esp + 1);
      validate_user_string ((char *) *(esp + 1));
      f->eax = sys_open ((char *) *(esp + 1));
      break;
    case SYS_FILESIZE:
      validate_user_ptr (esp + 1);
      f->eax = sys_filesize (*(esp + 1));
      break;
    case SYS_READ:
      validate_user_ptr (esp + 1);
      validate_user_ptr (esp + 2);
      validate_user_ptr (esp + 3);
      validate_user_buffer ((void *) *(esp + 2), *(esp + 3));
      f->eax = sys_read (*(esp + 1), (void *) *(esp + 2), *(esp + 3));
      break;
    case SYS_WRITE:
      validate_user_ptr (esp + 1);
      validate_user_ptr (esp + 2);
      validate_user_ptr (esp + 3);
      validate_user_buffer ((void *) *(esp + 2), *(esp + 3));
      f->eax = sys_write (*(esp + 1), (void *) *(esp + 2), *(esp + 3));
      break;
    case SYS_SEEK:
      validate_user_ptr (esp + 1);
      validate_user_ptr (esp + 2);
      sys_seek (*(esp + 1), *(esp + 2));
      break;
    case SYS_TELL:
      validate_user_ptr (esp + 1);
      f->eax = sys_tell (*(esp + 1));
      break;
    case SYS_CLOSE:
      validate_user_ptr (esp + 1);
      sys_close (*(esp + 1));
      break;
    default:
      sys_exit (-1);
      break;
    }
}

/* Validates that UADDR is a valid user address. */
static void
validate_user_ptr (const void *uaddr)
{
  if (uaddr == NULL || !is_user_vaddr (uaddr) || 
      pagedir_get_page (thread_current ()->pagedir, uaddr) == NULL)
    sys_exit (-1);
}

/* Validates that STR is a valid user string. */
static void
validate_user_string (const char *str)
{
  if (str == NULL)
    sys_exit (-1);
    
  char *s = (char *) str;
  while (true)
    {
      validate_user_ptr (s);
      if (*s == '\0')
        break;
      s++;
    }
}

/* Validates that BUFFER with SIZE bytes is valid. */
static void
validate_user_buffer (const void *buffer, unsigned size)
{
  if (buffer == NULL)
    sys_exit (-1);
    
  unsigned i;
  for (i = 0; i < size; i++)
    validate_user_ptr (buffer + i);
}

/* Reads a byte at user virtual address UADDR.
   Returns the byte value if successful, -1 if a segfault occurred. */
static int
get_user (const uint8_t *uaddr)
{
  if (!is_user_vaddr (uaddr))
    return -1;
  int result;
  asm ("movl $1f, %0; movzbl %1, %0; 1:"
       : "=&a" (result) : "m" (*uaddr));
  return result;
}

/* Writes BYTE to user address UDST.
   Returns true if successful, false if a segfault occurred. */
static bool
put_user (uint8_t *udst, uint8_t byte)
{
  if (!is_user_vaddr (udst))
    return false;
  int error_code;
  asm ("movl $1f, %0; movb %b2, %1; 1:"
       : "=&a" (error_code), "=m" (*udst) : "q" (byte));
  return error_code != -1;
}

/* System call implementations. */

static void
sys_halt (void)
{
  shutdown_power_off ();
}

static void
sys_exit (int status)
{
  struct thread *cur = thread_current ();
  cur->exit_status = status;
  thread_exit ();
}

static tid_t
sys_exec (const char *cmd_line)
{
  tid_t pid = process_execute (cmd_line);
  return pid;
}

static int
sys_wait (tid_t pid)
{
  return process_wait (pid);
}

static bool
sys_create (const char *file, unsigned initial_size)
{
  if (file == NULL || strlen (file) == 0)
    sys_exit (-1);
    
  lock_acquire (&filesys_lock);
  bool success = filesys_create (file, initial_size);
  lock_release (&filesys_lock);
  return success;
}

static bool
sys_remove (const char *file)
{
  if (file == NULL)
    sys_exit (-1);
    
  lock_acquire (&filesys_lock);
  bool success = filesys_remove (file);
  lock_release (&filesys_lock);
  return success;
}

static int
sys_open (const char *file)
{
  if (file == NULL)
    return -1;
    
  lock_acquire (&filesys_lock);
  struct file *f = filesys_open (file);
  lock_release (&filesys_lock);
  
  if (f == NULL)
    return -1;
    
  struct thread *cur = thread_current ();
  struct file_descriptor *fd = malloc (sizeof (struct file_descriptor));
  if (fd == NULL)
    {
      file_close (f);
      return -1;
    }
    
  fd->fd = cur->next_fd++;
  fd->file = f;
  list_push_back (&cur->fd_table, &fd->elem);
  
  return fd->fd;
}

/* Helper function to find file descriptor. */
static struct file_descriptor *
find_fd (int fd)
{
  struct thread *cur = thread_current ();
  struct list_elem *e;
  
  for (e = list_begin (&cur->fd_table); e != list_end (&cur->fd_table);
       e = list_next (e))
    {
      struct file_descriptor *f = list_entry (e, struct file_descriptor, elem);
      if (f->fd == fd)
        return f;
    }
  return NULL;
}

static int
sys_filesize (int fd)
{
  struct file_descriptor *f = find_fd (fd);
  if (f == NULL)
    return -1;
    
  lock_acquire (&filesys_lock);
  int size = file_length (f->file);
  lock_release (&filesys_lock);
  return size;
}

static int
sys_read (int fd, void *buffer, unsigned size)
{
  if (fd == 0)
    {
      /* Read from stdin. */
      unsigned i;
      uint8_t *buf = buffer;
      for (i = 0; i < size; i++)
        buf[i] = input_getc ();
      return size;
    }
    
  struct file_descriptor *f = find_fd (fd);
  if (f == NULL)
    return -1;
    
  lock_acquire (&filesys_lock);
  int bytes_read = file_read (f->file, buffer, size);
  lock_release (&filesys_lock);
  return bytes_read;
}

static int
sys_write (int fd, const void *buffer, unsigned size)
{
  if (fd == 1)
    {
      /* Write to stdout. */
      putbuf (buffer, size);
      return size;
    }
    
  struct file_descriptor *f = find_fd (fd);
  if (f == NULL)
    return -1;
    
  lock_acquire (&filesys_lock);
  int bytes_written = file_write (f->file, buffer, size);
  lock_release (&filesys_lock);
  return bytes_written;
}

static void
sys_seek (int fd, unsigned position)
{
  struct file_descriptor *f = find_fd (fd);
  if (f == NULL)
    return;
    
  lock_acquire (&filesys_lock);
  file_seek (f->file, position);
  lock_release (&filesys_lock);
}

static unsigned
sys_tell (int fd)
{
  struct file_descriptor *f = find_fd (fd);
  if (f == NULL)
    return 0;
    
  lock_acquire (&filesys_lock);
  unsigned position = file_tell (f->file);
  lock_release (&filesys_lock);
  return position;
}

static void
sys_close (int fd)
{
  struct file_descriptor *f = find_fd (fd);
  if (f == NULL)
    return;
    
  lock_acquire (&filesys_lock);
  file_close (f->file);
  lock_release (&filesys_lock);
  
  list_remove (&f->elem);
  free (f);
}
