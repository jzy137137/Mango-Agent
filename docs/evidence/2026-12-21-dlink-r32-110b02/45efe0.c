/* line: 0, address: 0x45efe0 */ __int64 __fastcall sub_45EFE0(__int64 a1, int a2, int a3)
/* line: 1 */ {
/* line: 2 */   const char **v3; // x19
/* line: 3 */   __int64 v4; // x21
/* line: 4 */   const char *v5; // x26
/* line: 5 */   const char *v6; // x27
/* line: 6 */   const char *v7; // x28
/* line: 7 */   const char *v8; // x20
/* line: 8 */   __int64 v9; // x0
/* line: 9 */   int v10; // w0
/* line: 10 */   int v11; // w0
/* line: 11 */   const char *v13; // [xsp+68h] [xbp-8h]
/* line: 12 */ 
/* line: 13 */   if ( a2 > a3 )
/* line: 14 */     return 0LL;
/* line: 15 */   v3 = (const char **)(a1 + 32LL * a2 + 24);
/* line: 16 */   v4 = a1 + 0x38 + 32 * ((unsigned int)(a3 - a2) + (__int64)a2);
/* line: 17 */   v5 = 0LL;
/* line: 18 */   v6 = 0LL;
/* line: 19 */   v7 = 0LL;
/* line: 20 */   v13 = 0LL;
/* line: 21 */   do
/* line: 22 */   {
/* line: 23 */     v8 = *(v3 - 2);
/* line: 24 */     if ( !strcmp(v8, "TZLocation") )
/* line: 25 */       v5 = *v3;
/* line: 26 */     if ( !strcmp(v8, "NTP") )
/* line: 27 */       v7 = *v3;
/* line: 28 */     if ( !strcmp(v8, "NTPServer") )
/* line: 29 */       v13 = *v3;
/* line: 30 */     if ( !strcmp(v8, "ManualDaylightSaving") )
/* line: 31 */       v6 = *v3;
/* line: 32 */     v3 += 4;
/* line: 33 */   }
/* line: 34 */   while ( v3 != (const char **)v4 );
/* line: 35 */   if ( v5 )
/* line: 36 */   {
/* line: 37 */     write_csman_str(
/* line: 38 */       *(unsigned int *)((char *)&g_csman_fd + _ReadStatusReg(ARM64_SYSREG(3, 3, 0xD, 0, 2))),
/* line: 39 */       458753LL,
/* line: 40 */       v5);
/* line: 41 */     sub_4872C0("%s:%d (fota -T %s)\n", "process_SetTimeSettings_action", 79LL, v5);
/* line: 42 */     v9 = syscall(178LL);
/* line: 43 */     _exec_cmd(v9, "ws-hnap/SetTimeSettings.c", "process_SetTimeSettings_action", 80LL, "fota -T %s&", v5);
/* line: 44 */     sleep(5u);
/* line: 45 */   }
/* line: 46 */   if ( v13 )
/* line: 47 */     write_csman_str(
/* line: 48 */       *(unsigned int *)((char *)&g_csman_fd + _ReadStatusReg(ARM64_SYSREG(3, 3, 0xD, 0, 2))),
/* line: 49 */       458768LL,
/* line: 50 */       v13);
/* line: 51 */   if ( v7 )
/* line: 52 */   {
/* line: 53 */     v10 = strcmp(v7, "true");
/* line: 54 */     write_csman_int(
/* line: 55 */       *(unsigned int *)((char *)&g_csman_fd + _ReadStatusReg(ARM64_SYSREG(3, 3, 0xD, 0, 2))),
/* line: 56 */       458764LL,
/* line: 57 */       v10 != 0);
/* line: 58 */   }
/* line: 59 */   if ( v6 )
/* line: 60 */   {
/* line: 61 */     v11 = strcmp(v6, "true");
/* line: 62 */     write_csman_int(
/* line: 63 */       *(unsigned int *)((char *)&g_csman_fd + _ReadStatusReg(ARM64_SYSREG(3, 3, 0xD, 0, 2))),
/* line: 64 */       458785LL,
/* line: 65 */       v11 == 0);
/* line: 66 */   }
/* line: 67 */   return 0LL;
/* line: 68 */ }