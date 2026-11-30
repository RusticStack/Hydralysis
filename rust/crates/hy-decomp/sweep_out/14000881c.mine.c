
dword FUN_14000881c(void)

{
  longlong unaff_GS_OFFSET;
  
  return *(dword *)(*(longlong *)
                     (*(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x30) + 0x60) + 0x20) + 8) >>
         0x1f;
}

