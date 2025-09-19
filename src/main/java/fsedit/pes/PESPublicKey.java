package fsedit.pes;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import lombok.AllArgsConstructor;
import lombok.Getter;
import mytest.pun31.SimpleHash;

import java.util.Map;

@Getter
@AllArgsConstructor
public class PESPublicKey {
    Pairing pairing;
    Element g;
    Element h;
    Element e_gh_alpha;
    Element ga;
    Element gb;
    Map<String,Element>vx;
    Element[] ui;
    Element g1;
    Element g2;
    Element[] f;
    SimpleHash[] Hf;
    Element g3;
    Element u;
    Element v;
    Element w;

    public int getLen(){
        int len=e_gh_alpha.toBytes().length+ga.toBytes().length+gb.toBytes().length
                +g1.toBytes().length+g2.toBytes().length+g3.toBytes().length
                +u.toBytes().length+v.toBytes().length+w.toBytes().length;
        for(int i=0;i<ui.length;i++){
            len+=ui[i].toBytes().length;
        }
        for(int i=0;i<f.length;i++){
            len+=f[i].toBytes().length;
        }
        for(String x: vx.keySet()){
            len+=vx.get(x).toBytes().length;
        }
        return len;
    }
}
