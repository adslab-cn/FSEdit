package test.tdsc;

public class TDSCTest {
//    String[] dwAttr = {"1","3","4","7"};
//    String[] auAttr = {"1","3","5","7"};
//    Integer L = 10;
//    TDSC tdsc;
//    DWPublicSecretKey dwPublicSecretKey;
//    AUAttrSecretKey auAttrSecretKey;
//    TDSCSignature tdscSignature;
//    List<Integer> am;
//    @Before
//    public void beforeTest() {
//        tdsc = new TDSC();
//        tdsc.setup(L);
//        am = new ArrayList<>(Arrays.asList(0,1,2));
//    }
//    @Test
//    public void testKeyGen() throws NoSuchAlgorithmException, Exception {
//            dwPublicSecretKey = tdsc.kGenDW(tdsc.mpk,tdsc.msk,dwAttr,"dw1");
//            auAttrSecretKey = tdsc.kGenAU(tdsc.mpk,tdsc.msk,auAttr,"au1");
//    }
//    @Test
//    public void testSign() throws NoSuchAlgorithmException, Exception{
//        testKeyGen();
//        long begin = System.currentTimeMillis();
//
//        String message="00,11,22,33,44,55,66,77,88,99";
//        String policy = "1 and 3 and 7";//ABE的policy
//        String[] re = message.split(",");
//        List<byte[]> m = new ArrayList<byte[]>();
//        for(int i=0;i<re.length;i++){
//            m.add(re[i].getBytes());
//        }
//        tdscSignature = tdsc.sign(tdsc.mpk,message,m,policy,dwPublicSecretKey,am);
//        long end = System.currentTimeMillis();
//        System.out.println("sign时间："+String.valueOf(end-begin)+"ms");
//
//        begin = System.currentTimeMillis();
//        tdsc.verify(tdsc.mpk,dwPublicSecretKey,policy,tdscSignature.message,tdscSignature,dwPublicSecretKey.AskdID_SDW);
//        end = System.currentTimeMillis();
//        System.out.println("verify时间："+String.valueOf(end-begin)+"ms");
//    }
//    @Test
//    public void testSan()throws NoSuchAlgorithmException, Exception{
//        long begin = System.currentTimeMillis();
//        String message="00,11,22,33,44,55,66,77,88,99";
//        String policy = "1 and 3 and 7";//ABE的policy
//        String[] re = message.split(",");
//        List<byte[]> m = new ArrayList<byte[]>();
//        for(int i=0;i<re.length;i++){
//            m.add(re[i].getBytes());
//        }
//        List<Integer> dm = new ArrayList<>(Arrays.asList(0,1));//允许修改的消息的下标
//        String messageChg="01,10,22,33,44,55,66,77,88,99";
//        List<byte[]> msan = m;
//        msan.set(0,"01".getBytes());
//        msan.set(1,"10".getBytes());
//        begin = System.currentTimeMillis();
//        TDSCSignature tdscSignatureChg = tdsc.signChg(tdsc.mpk,dwPublicSecretKey,messageChg,msan,policy,tdscSignature,dm,auAttrSecretKey);
//        long end = System.currentTimeMillis();
//        System.out.println("signChg时间："+String.valueOf(end-begin)+"ms");
//
//        begin = System.currentTimeMillis();
//        tdsc.verify(tdsc.mpk,dwPublicSecretKey,policy,tdscSignatureChg.message,tdscSignatureChg,auAttrSecretKey.ABS_AskaID_SAU);
//        end = System.currentTimeMillis();
//        System.out.println("verify时间："+String.valueOf(end-begin)+"ms");
//        System.out.println(tdsc.trace(tdsc.mpk,tdscSignatureChg));
//    }
}
