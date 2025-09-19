package fceds.tabs.automorphicSignature;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class AUTPublicParam {
    private Element G;
    private Element H;
    private Element F;
    private Element K;
    private Element T;
    public int getLen(){
        int len= G.toBytes().length+H.toBytes().length+F.toBytes().length+K.toBytes().length+T.toBytes().length;
        return len;
    }
}
