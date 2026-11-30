
qword FUN_140008800(void)

{
  longlong unaff_GS_OFFSET;
  
  return (qword)(unkuint3)
                ((dword)*(undefined4 *)
                         (*(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x30) + 0x60) + 0xbc) >> 8)
         & 0xffffffffffffff01;
}

