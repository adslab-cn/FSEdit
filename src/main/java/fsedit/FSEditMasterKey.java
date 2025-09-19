package fsedit;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;

import java.util.Map;

@Getter
@AllArgsConstructor
public class FSEditMasterKey {
    Element[] mk;//PES
    Element[] tk;//PES
    Map<Element,String> st;
    Map<String,Element[]> ssk;//AEQ
}
