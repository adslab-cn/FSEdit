package test.finalTest;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import junit.framework.TestCase;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;

public class CurveBenchMarkTest extends TestCase {
    private static final String default_path = "benchmarks/mytest/";

    public void testAttrChange() {
        String[] param = new String[]{"MNT159", "MNT224"};
        Pairing pairing;
        int roundNum = 500;
        for (int j = 0; j < param.length; j++) {
            pairing = PairingFactory.getPairing("params/" + param[j] + ".properties");
            Element g = pairing.getG1().newRandomElement().getImmutable();
            Element h = pairing.getG2().newRandomElement().getImmutable();
            Element r = pairing.getZr().newRandomElement().getImmutable();
            Element egh = pairing.pairing(g, h).getImmutable();
            long[] res = new long[3];
            for (int i = 0; i < roundNum; i++) {
                long begin = System.currentTimeMillis();
                g.powZn(r);
                long end = System.currentTimeMillis();
                res[0] += end - begin;
                begin = System.currentTimeMillis();
                h.powZn(r);
                end = System.currentTimeMillis();
                res[1] += end - begin;
                begin = System.currentTimeMillis();
                pairing.pairing(g, h);
                end = System.currentTimeMillis();
                res[2] += end - begin;
            }
            String out=param[j]+": ";
            for (int i = 0; i < res.length; i++) {
                res[i] = res[i]/roundNum;
                out+=String.valueOf(res[i])+": ";
            }
            try {
                String fileName = default_path + "computer_bench_" + param[j] + ".txt";
                File file = new File(fileName);
                if (!file.exists()) {
                    file.createNewFile();
                }
                FileOutputStream fos1=new FileOutputStream(file);
                OutputStreamWriter dos1=new OutputStreamWriter(fos1);
                dos1.write(out);
                dos1.close();
            }catch (Exception e){
                e.printStackTrace();
            }

        }


    }
}
